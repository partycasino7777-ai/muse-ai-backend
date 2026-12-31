"""Telegram control for the cloud-backup system + new-mail notifications.

Owner request (2026-12-31): everything controllable from Telegram, and new
mail must show in Telegram too. This module adds, on the ONE existing bot
(@Museaiagent11_bot, webhook receiver in telegram_webhook.py):

  /clouds    cloud status (destinations, Google slots, env, scheduler)
  /google    connected Google accounts + login links for empty slots
  /mail      latest mails across connected Google accounts
  /backup    run Gmail backup + Drive transfer-out now (background)
  /overflow  overflow status / run overflow check now (background)
  /storage   storage report: Google source + Blomp/Dropbox/TeraBox
  /alerts    storage alerts (daily report via button)
  /cloudhelp cloud command list + buttons

Plus a new-mail watcher thread: when TG_TOKEN + TG_CHAT env are present
AND at least one Google account is connected, it polls the Gmail API
every MAIL_POLL_SECONDS (default 180) and sends one Telegram message per
NEW mail (account, sender, subject, snippet, time — never the body).
Dedupe + per-account marker persist in Neon (tables cloud_mail_state /
cloud_mail_notified) so restarts and Render spin-downs do not re-notify
old mail; the first run per account only seeds the marker (no flood of
old mail) and sends one "mail watch started" summary.

Honest limit: Render free sleeps after ~15 min idle and there is no
artificial keep-alive (owner rule), so while asleep the watcher is not
polling — new-mail messages then arrive after the next wake-up (a
Telegram command, a shop visit, the daily backup hour...), not instantly.

Isolation: telegram_webhook imports this module in try/except and wraps
every call; failures here can never break shop/orders/income/existing
telegram commands. Secrets are read from env per call, never logged,
never included in any message (status shows env NAMES only). Originals
are still deleted only behind the owner-approval gate in
blomp_backup.service (APPROVE_CLEANUP=0 default untouched).
"""
import hashlib, json, logging, os, threading, time, traceback
import urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

import cloud_backup_web as cbw

CLOUD_COMMANDS = ("/clouds", "/google", "/mail", "/backup", "/overflow",
                  "/storage", "/alerts", "/cloudhelp", "/transfermail",
                  "/automail", "/transfer")
MAIL_ENV = ["TG_TOKEN", "TG_CHAT", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"]
GMAIL_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
DEFAULT_BASE = "https://muse-ai-backend-mnma.onrender.com"
DHAKA = timezone(timedelta(hours=6))

HELP_CLOUD = (
    "☁️ Cloud control (owner-only):\n"
    "/clouds — cloud status (Blomp/Dropbox/TeraBox + Google)\n"
    "/storage — storage report, kothay koto free\n"
    "/google — connected Google account + login link\n"
    "/mail — latest mail gulo (sender, subject, time)\n"
    "/backup — ekhoni Gmail backup + Drive transfer chalao\n"
    "/transfer — TRANSFER mode: copy + verify hole Google theke "
    "delete, jayga khali hobe (owner approval)\n"
    "/overflow — full cloud theke onno cloud-e transfer check\n"
    "/alerts — storage alert (daily report button-e ache)\n"
    "/transfermail <from> <to> — ek mail theke onno mail-e sob "
    "mail+Drive copy (confirm lagbe)\n"
    "/automail <from> <to> on|off — purono mail-e notun mail "
    "ashle auto-copy\n"
    "Notun mail ashle nije thekei Telegram-e message asbe 📧\n"
    "Original file delete hobe shudhu tomar approval + verify-r pore.")

_watcher_started = False
_watcher_lock = threading.Lock()
_backup_running = False
_backup_lock = threading.Lock()

# Transfer progress must be visible in Render logs (2026-12-31: a
# /transfer run was killed by a redeploy and left no trace at all).
# Counts/ids only -- never secret values, never mail content.
logger = logging.getLogger("cloud_telegram.transfer")
if not logger.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("%(asctime)s %(name)s %(message)s"))
    logger.addHandler(_h)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def _env(env=None):
    return os.environ if env is None else env


def _missing(env, names):
    return [n for n in names if not str(env.get(n, "")).strip()]


def _human(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def _fmt_time_ms(ms):
    try:
        return datetime.fromtimestamp(int(ms) / 1000, DHAKA).strftime(
            "%d %b %Y, %I:%M %p") + " (Dhaka)"
    except Exception:
        return ""


# --------------------------------------------------------------------------
# Telegram send (owner only). Token from env per call, never logged.
# --------------------------------------------------------------------------
ADMIN_CHATS_KEY = "__admin_chats__"
_DEFAULT_ADMIN_USERS = {"chimesell1"}


def _admin_usernames(env):
    users = set(_DEFAULT_ADMIN_USERS)
    for part in str(env.get("TG_ADMIN_USERS", "")).split(","):
        part = part.strip().lstrip("@").lower()
        if part:
            users.add(part)
    return users


def register_admin_chat(chat_id, username, env=None):
    """Owner's other account (@chimesell1) messaged the bot: remember
    its chat id so notifications go there too. Returns True if saved."""
    env = _env(env)
    name = str(username or "").strip().lstrip("@").lower()
    if not chat_id or name not in _admin_usernames(env):
        return False
    try:
        state = make_mail_state(env)[0]
        marker = state.get_marker(ADMIN_CHATS_KEY) or {}
        chats = [str(c) for c in marker.get("chats", [])]
        if str(chat_id) not in chats:
            chats.append(str(chat_id))
            state.save_marker(ADMIN_CHATS_KEY, {"chats": chats})
        return True
    except Exception:
        return False


def _notify_chats(env):
    chats = []
    for raw in [env.get("TG_CHAT", "")] + \
            str(env.get("TG_ADMIN_CHATS", "")).split(","):
        raw = str(raw).strip()
        if raw and raw not in chats:
            chats.append(raw)
    try:
        marker = make_mail_state(env)[0].get_marker(ADMIN_CHATS_KEY) or {}
        for c in marker.get("chats", []):
            if str(c) not in chats:
                chats.append(str(c))
    except Exception:
        pass
    return chats


def notify_owner(text, env=None, send=None):
    """Send to TG_CHAT + registered admin chats. True if any sent."""
    env = _env(env)
    if send is not None:
        try:
            send(text[:4000])
            return True
        except Exception:
            return False
    token = str(env.get("TG_TOKEN", "")).strip()
    chats = _notify_chats(env)
    if not token or not chats:
        return False
    sent = False
    for chat in chats:
        try:
            data = urllib.parse.urlencode(
                {"chat_id": chat, "text": text[:4000]}).encode()
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{token}/sendMessage",
                data=data)
            with urllib.request.urlopen(req, timeout=20) as r:
                sent = bool(json.loads(r.read() or b"{}").get("ok")) or sent
        except Exception:
            continue
    return sent


class TelegramNotifyBot:
    """Minimal bot adapter for blomp_backup Scheduler: .send(text) only.
    Never polls — the webhook receiver owns Telegram updates."""

    def __init__(self, env=None, send=None):
        self.env = env
        self._send = send

    def send(self, text, chat=None):
        return notify_owner(text, env=self.env, send=self._send)


def cloud_menu_keyboard():
    rows = [
        [("☁️ Clouds", "cloud:clouds"), ("📦 Storage", "cloud:storage")],
        [("📧 Mail", "cloud:mail"), ("🔐 Google", "cloud:google")],
        [("▶️ Backup now", "cloud:backup"),
         ("🔁 Overflow", "cloud:overflow")],
        [("📤 Transfer (copy+verify+delete)", "cloud:transfer")],
        [("🚨 Alerts", "cloud:alerts"), ("📊 Report", "cloud:report")],
    ]
    return {"inline_keyboard": [
        [{"text": label, "callback_data": data} for label, data in row]
        for row in rows]}


# --------------------------------------------------------------------------
# Accounts / service construction
# --------------------------------------------------------------------------
def connected_accounts(env=None, store=None):
    env = _env(env)
    try:
        store = store or cbw.make_store(env)[0]
        return [a for a in store.list_accounts() if a.get("refresh_token")]
    except Exception:
        return []


def build_service(env=None, store=None):
    """BackupService with Neon-stored Google tokens winning over file."""
    env = _env(env)
    from blomp_backup.config import load_config, GoogleAccount
    from blomp_backup.service import BackupService
    config = load_config()
    accounts = connected_accounts(env, store)
    if accounts:
        config.google = [
            GoogleAccount(a["slot"], a.get("email", ""),
                          config.google_client_id,
                          config.google_client_secret,
                          a["refresh_token"]) for a in accounts]
    try:  # Dropbox destinations connected via /login/dropbox (Neon)
        cbw.inject_dropbox_accounts(config, env)
    except Exception:
        pass  # Dropbox must never break Google/Blomp commands
    try:  # TeraBox destinations connected via /connect/terabox (Neon)
        cbw.inject_terabox_accounts(config, env)
    except Exception:
        pass  # TeraBox must never break Google/Blomp commands
    return BackupService(config)


def _public_base(env):
    return (str(env.get("PUBLIC_BASE_URL", "")).strip()
            or DEFAULT_BASE).rstrip("/")


# --------------------------------------------------------------------------
# Gmail API (metadata only — bodies are never fetched for notifications)
# --------------------------------------------------------------------------
def _http(env=None, http=None):
    if http is not None:
        return http
    import requests
    return requests


def _access_token(http, env, account):
    from blomp_backup.google_login import refresh_access_token
    return refresh_access_token(
        http, str(env.get("GOOGLE_CLIENT_ID", "")).strip(),
        str(env.get("GOOGLE_CLIENT_SECRET", "")), account["refresh_token"],
        slot=account.get("slot"))


def _gmail_list(http, token, query, max_results):
    r = http.get(f"{GMAIL_BASE}/messages",
                 headers={"Authorization": f"Bearer {token}"},
                 params={"q": query, "maxResults": str(max_results)},
                 timeout=30)
    if r.status_code != 200:
        from blomp_backup.google_errors import google_http_error
        raise google_http_error("Gmail list", r)
    return [m["id"] for m in (r.json().get("messages") or [])]


def _gmail_meta(http, token, message_id):
    r = http.get(f"{GMAIL_BASE}/messages/{message_id}",
                 headers={"Authorization": f"Bearer {token}"},
                 params=[("format", "metadata"),
                         ("metadataHeaders", "From"),
                         ("metadataHeaders", "Subject"),
                         ("metadataHeaders", "Date")],
                 timeout=30)
    if r.status_code != 200:
        from blomp_backup.google_errors import google_http_error
        raise google_http_error("Gmail get", r)
    data = r.json()
    headers = {h.get("name", "").lower(): h.get("value", "")
               for h in (data.get("payload") or {}).get("headers") or []}
    return {"id": data.get("id", message_id),
            "sender": headers.get("from", "(unknown sender)"),
            "subject": headers.get("subject", "(no subject)"),
            "date": headers.get("date", ""),
            "snippet": (data.get("snippet") or "")[:300],
            "internal_date_ms": int(data.get("internalDate") or 0)}


def latest_mails(env=None, store=None, http=None, per_account=5):
    """Latest inbox mails across connected accounts, newest first.
    Returns (mails, errors) — errors are account emails + error type."""
    env = _env(env)
    http = _http(env, http)
    mails, errors = [], []
    for account in connected_accounts(env, store):
        try:
            token = _access_token(http, env, account)
            for mid in _gmail_list(http, token, "in:inbox", per_account):
                meta = _gmail_meta(http, token, mid)
                meta["account"] = account.get("email", "")
                meta["slot"] = account.get("slot")
                mails.append(meta)
        except Exception as e:
            errors.append(f"{account.get('email', '?')}: {type(e).__name__}")
    mails.sort(key=lambda m: m["internal_date_ms"], reverse=True)
    return mails, errors


def format_mail(meta, heading="📧 New mail"):
    lines = [heading,
             f"Account: {meta.get('account', '')}",
             f"From: {meta.get('sender', '')}",
             f"Subject: {meta.get('subject', '')}"]
    when = _fmt_time_ms(meta.get("internal_date_ms")) or meta.get("date", "")
    if when:
        lines.append(f"Time: {when}")
    if meta.get("snippet"):
        lines.append(f"\n{meta['snippet']}")
    return "\n".join(lines)[:4000]


# --------------------------------------------------------------------------
# Persistent mail state (Neon) + in-memory fallback for local dev/tests
# --------------------------------------------------------------------------
class NeonMailState:
    """Per-account marker + notified-message dedupe in Neon Postgres
    (parameterized HTTP SQL, same pattern as the token store)."""

    def __init__(self, database_url="", sql=None):
        self.sql = sql or cbw._neon_sql_factory(database_url)
        self._ready = False

    def _ensure(self):
        if not self._ready:
            self.sql("CREATE TABLE IF NOT EXISTS cloud_mail_state "
                     "(account TEXT PRIMARY KEY, data JSONB, "
                     "updated_at TIMESTAMPTZ DEFAULT now())")
            self.sql("CREATE TABLE IF NOT EXISTS cloud_mail_notified "
                     "(account TEXT, message_id TEXT, "
                     "notified_at TIMESTAMPTZ DEFAULT now(), "
                     "PRIMARY KEY (account, message_id))")
            self._ready = True

    def get_marker(self, account_key):
        self._ensure()
        rows = self.sql("SELECT data FROM cloud_mail_state "
                        "WHERE account=$1", [account_key]).get("rows") or []
        if not rows:
            return None
        data = rows[0].get("data")
        return json.loads(data) if isinstance(data, str) else data

    def save_marker(self, account_key, marker):
        self._ensure()
        self.sql("INSERT INTO cloud_mail_state (account,data) "
                 "VALUES ($1,$2::jsonb) ON CONFLICT (account) "
                 "DO UPDATE SET data=$2::jsonb, updated_at=now()",
                 [account_key, json.dumps(marker)])

    def claim(self, account_key, message_id):
        """True if this (account, message) was not notified before."""
        self._ensure()
        rows = self.sql("INSERT INTO cloud_mail_notified "
                        "(account,message_id) VALUES ($1,$2) "
                        "ON CONFLICT DO NOTHING RETURNING message_id",
                        [account_key, message_id]).get("rows") or []
        return bool(rows)

    def release(self, account_key, message_id):
        self._ensure()
        self.sql("DELETE FROM cloud_mail_notified "
                 "WHERE account=$1 AND message_id=$2",
                 [account_key, message_id])


class MemoryMailState:
    """Local-dev fallback only: dedupe does NOT survive restart."""

    def __init__(self):
        self.markers = {}
        self.notified = set()

    def get_marker(self, account_key):
        return self.markers.get(account_key)

    def save_marker(self, account_key, marker):
        self.markers[account_key] = marker

    def claim(self, account_key, message_id):
        key = (account_key, message_id)
        if key in self.notified:
            return False
        self.notified.add(key)
        return True

    def release(self, account_key, message_id):
        self.notified.discard((account_key, message_id))


_memory_state = MemoryMailState()


def make_mail_state(env=None, sql=None):
    env = _env(env)
    if sql is not None:
        return NeonMailState(sql=sql), "neon-postgres"
    url = str(env.get("DATABASE_URL", "")).strip()
    if url:
        return NeonMailState(url), "neon-postgres"
    return _memory_state, "ephemeral-memory"


def mail_watch_status(env=None, store=None):
    """Names-only status: why the watcher is on/off. Never values."""
    env = _env(env)
    missing = _missing(env, MAIL_ENV)
    accounts = connected_accounts(env, store)
    _, state_kind = make_mail_state(env)
    return {
        "watcher_started": _watcher_started,
        "env_missing": missing,
        "connected_google_accounts": len(accounts),
        "poll_seconds": _poll_seconds(env),
        "dedupe_store": state_kind,
        "ready": not missing and bool(accounts),
        "note": "Render free sleeps ~15 min idle (no keep-alive), so "
                "mail alerts can be delayed until next wake-up.",
    }


def _poll_seconds(env):
    try:
        return max(60, min(3600, int(env.get("MAIL_POLL_SECONDS", 180))))
    except Exception:
        return 180


def _account_key(account):
    return f"slot{account.get('slot')}:{(account.get('email') or '').lower()}"


def poll_once(env=None, store=None, http=None, send=None, state=None,
              now_ms=None, max_notify_per_account=10):
    """One watcher pass over all connected accounts. Never raises.
    First run per account seeds the marker (no old-mail flood)."""
    env = _env(env)
    summary = {"accounts": 0, "notified": 0, "seeded": [], "errors": []}
    if _missing(env, MAIL_ENV):
        summary["errors"].append("env missing: "
                                 + ", ".join(_missing(env, MAIL_ENV)))
        return summary
    http = _http(env, http)
    state = state or make_mail_state(env)[0]
    now_ms = int(now_ms or time.time() * 1000)
    for account in connected_accounts(env, store):
        summary["accounts"] += 1
        key = _account_key(account)
        try:
            token = _access_token(http, env, account)
            marker = state.get_marker(key)
            if marker is None:
                latest_ms = now_ms
                ids = _gmail_list(http, token, "in:inbox", 1)
                if ids:
                    latest_ms = max(
                        now_ms,
                        _gmail_meta(http, token, ids[0])["internal_date_ms"])
                state.save_marker(key, {"last_internal_date_ms": latest_ms,
                                        "seeded_at_ms": now_ms})
                summary["seeded"].append(account.get("email", ""))
                notify_owner(
                    "📬 Mail watch chalu holo: "
                    f"{account.get('email', '')}\n"
                    "Ekhon theke notun mail ashle Telegram-e dekhabe. "
                    "Purono mail diye flood korbo na.", env=env, send=send)
                continue
            last_ms = int(marker.get("last_internal_date_ms") or 0)
            query = f"in:inbox after:{max(0, last_ms // 1000 - 120)}"
            metas = []
            for mid in _gmail_list(http, token, query, 25):
                meta = _gmail_meta(http, token, mid)
                if meta["internal_date_ms"] > last_ms:
                    meta["account"] = account.get("email", "")
                    metas.append(meta)
            metas.sort(key=lambda m: m["internal_date_ms"])
            new_last = last_ms
            sent_here = 0
            for meta in metas:
                if sent_here >= max_notify_per_account:
                    break  # rest next poll; marker only passes sent mail
                if not state.claim(key, meta["id"]):
                    new_last = max(new_last, meta["internal_date_ms"])
                    continue  # already notified before a restart
                if notify_owner(format_mail(meta), env=env, send=send):
                    summary["notified"] += 1
                    sent_here += 1
                    new_last = max(new_last, meta["internal_date_ms"])
                    _maybe_auto_copy(env, store, http, send, state,
                                     account, meta)
                else:
                    state.release(key, meta["id"])  # retry next poll
                    summary["errors"].append(
                        f"{account.get('email', '?')}: telegram send failed")
                    break
            if new_last != last_ms:
                state.save_marker(key, {"last_internal_date_ms": new_last,
                                        "seeded_at_ms":
                                            marker.get("seeded_at_ms")})
        except Exception as e:
            summary["errors"].append(
                f"{account.get('email', '?')}: {type(e).__name__}")
    return summary


def maybe_notify_storage_alerts(env=None, service=None, send=None,
                                state=None, service_factory=None):
    """Notify storage alerts once per distinct alert set (deduped via
    the mail-state store). Returns alerts list. Never raises."""
    env = _env(env)
    try:
        service = service or (service_factory or build_service)(env)
        alerts = service.storage_alerts()
        if not alerts:
            return []
        signature = hashlib.sha256(
            "\n".join(sorted(alerts)).encode()).hexdigest()
        state = state or make_mail_state(env)[0]
        marker = state.get_marker("__storage_alerts__") or {}
        if marker.get("signature") == signature:
            return alerts  # already told the owner about this exact set
        if notify_owner("🚨 Storage alert:\n" + "\n".join(alerts),
                        env=env, send=send):
            state.save_marker("__storage_alerts__",
                              {"signature": signature,
                               "at_ms": int(time.time() * 1000)})
        return alerts
    except Exception:
        return []


def start_mail_watcher_if_configured(env=None, store=None, http=None,
                                     send=None, state=None):
    """Start watcher thread only when TG env + Google account present.
    Returns status dict; never raises, never polls Telegram updates."""
    global _watcher_started
    env = _env(env)
    try:  # previous backup died mid-run? warn owner (never breaks boot)
        check_interrupted_backup(env=env, send=send, state=state)
    except Exception:
        pass
    try:  # unfinished transfer job + stale heartbeat -> auto-resume
        maybe_resume_transfer(env=env, store=store, send=send,
                              state=state)
    except Exception:
        pass
    with _watcher_lock:
        if _watcher_started:
            return {"mail_watcher": "already-started"}
        status = mail_watch_status(env, store)
        if not status["ready"]:
            return {"mail_watcher": "off",
                    "env_missing": status["env_missing"],
                    "connected_google_accounts":
                        status["connected_google_accounts"]}
        _watcher_started = True

    def _loop():
        last_alert_check = 0.0
        while True:
            try:
                poll_once(env=env, store=store, http=http, send=send,
                          state=state)
            except Exception:
                pass  # poll_once already isolates per-account errors
            if time.time() - last_alert_check >= 3600:
                last_alert_check = time.time()
                maybe_notify_storage_alerts(env=env, send=send, state=state)
            time.sleep(_poll_seconds(env))

    threading.Thread(target=_loop, daemon=True,
                     name="mail-watcher").start()
    return {"mail_watcher": "started",
            "poll_seconds": _poll_seconds(env)}


# --------------------------------------------------------------------------
# Cloud event notifications (backup / overflow results)
# --------------------------------------------------------------------------
def _short_error(exc):
    """Sanitized 'Type: message' (emails/tokens/cookies/URL queries
    redacted, ~200 chars) -- safe for Telegram. Full traceback goes
    to stdout/logs via traceback.print_exc() at the call site."""
    try:
        from blomp_backup.storage import short_error
        return short_error(exc)
    except Exception:
        return type(exc).__name__ if isinstance(exc, BaseException) \
            else "error"


def backup_result_text(backup=None, drive=None, base=None):
    base = (base or DEFAULT_BASE).rstrip("/")
    lines = ["✅ Backup sesh"]
    skipped_large = 0
    cap_hit = False
    needs_relogin = []
    max_file_bytes = None
    if backup is not None:
        lines.append(f"Gmail: {backup.get('new', 0)} notun, "
                     f"{backup.get('skipped', 0)} skipped, "
                     f"{backup.get('verified', 0)} verified, "
                     f"{backup.get('large_attachments', 0)} boro attachment")
        if backup.get("failed"):
            lines.append(f"⚠️ Gmail: {backup['failed']} item/account "
                         f"failed — porer backup-e abar try hobe, "
                         f"original rakha ache.")
            if backup.get("first_error"):
                lines.append("Prothom error: "
                             + _short_error(str(backup["first_error"])))
        if backup.get("attachments_failed"):
            lines.append(f"⚠️ {backup['attachments_failed']} attachment "
                         f"save hoyni — mail-er .eml verified ache.")
        skipped_large += len(backup.get("skipped_large") or [])
        cap_hit = cap_hit or bool(backup.get("cap_hit"))
        needs_relogin += list(backup.get("needs_relogin") or [])
        max_file_bytes = backup.get("max_file_bytes") or max_file_bytes
    if drive is not None:
        moved = drive.get("moved") or []
        total = sum(m.get("size", 0) for m in moved)
        lines.append(f"Drive: {len(moved)} file transfer+verified "
                     f"({_human(total)}), {drive.get('skipped', 0)} skipped, "
                     f"{len(drive.get('failed') or [])} failed")
        if drive.get("failed"):
            lines.append("Prothom Drive error: " + _short_error(
                str((drive["failed"][0] or {}).get("reason", ""))))
        lines.append("Google original rakha ache — delete hobe shudhu "
                     "tomar approval-r pore.")
        skipped_large += len(drive.get("skipped_large") or [])
        cap_hit = cap_hit or bool(drive.get("cap_hit"))
        needs_relogin += list(drive.get("needs_relogin") or [])
        max_file_bytes = drive.get("max_file_bytes") or max_file_bytes
    if skipped_large:
        cap_mb = (f"{max_file_bytes // (1024 * 1024)}MB"
                  if max_file_bytes else "limit")
        lines.append(f"⚠️ {skipped_large}ta boro mail/file skip hoyeche "
                     f"({cap_mb}-r beshi) — original Google-ei ache, "
                     f"delete hoy ni.")
    if cap_hit:
        lines.append("ℹ️ Ei run-e batch limit sesh — abar /backup dile "
                     "porer batch hobe (duplicate hobe na).")
    for slot in dict.fromkeys(needs_relogin):
        lines.append(f"🔐 Slot {slot} abar login lagbe (token expired/"
                     f"revoked): {base}/login/google/{slot}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Interrupted-backup detection: marker in the mail-state store (Neon in
# production). Set before a backup job, cleared after its result
# notify. If the process dies mid-backup (Render restart/OOM), the
# marker survives and startup warns the owner. Best-effort throughout:
# marker problems must never break backup or startup.
# --------------------------------------------------------------------------
BACKUP_MARKER_KEY = "__backup_running__"
BACKUP_MARKER_MIN_AGE = 120  # seconds


def _backup_marker_set(env=None, state=None, now=None):
    try:
        state = state or make_mail_state(env)[0]
        state.save_marker(BACKUP_MARKER_KEY,
                          {"started_at": int(now or time.time())})
        return True
    except Exception:
        return False


def _backup_marker_clear(env=None, state=None):
    try:
        state = state or make_mail_state(env)[0]
        state.save_marker(BACKUP_MARKER_KEY, {})
        return True
    except Exception:
        return False


def check_interrupted_backup(env=None, send=None, state=None, now=None,
                             _defer=True):
    """Startup check: a leftover marker older than 2 min means the
    previous backup died mid-run (server restart) -> notify owner and
    clear. A younger marker gets a deferred re-check. Never raises.
    Returns True when the owner was notified."""
    env = _env(env)
    try:
        state = state or make_mail_state(env)[0]
        marker = state.get_marker(BACKUP_MARKER_KEY) or {}
        started = int(marker.get("started_at") or 0)
        if not started:
            return False
        age = int(now or time.time()) - started
        if age < BACKUP_MARKER_MIN_AGE:
            if _defer:  # re-check once it is old enough
                timer = threading.Timer(
                    BACKUP_MARKER_MIN_AGE - age + 5,
                    lambda: check_interrupted_backup(
                        env=env, send=send, state=state, _defer=False))
                timer.daemon = True
                timer.start()
            return False
        _backup_marker_clear(env=env, state=state)  # clear first: once
        notify_owner("⚠️ Backup majhkhane bondho hoyechilo (server "
                     "restart) — kichu delete hoy ni. Abar /backup dao, "
                     "baki batch theke cholbe (duplicate hobe na).",
                     env=env, send=send)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------
# Persistent transfer job (Neon via mail-state store; ephemeral-memory
# fallback flagged by make_mail_state kind and does NOT survive restart).
# 2026-12-31 live failure: /transfer thread was killed by a redeploy
# 3 min after starting, then free-instance spin-downs; nothing resumed,
# nothing was logged, owner saw no movement. Now: job record is written
# BEFORE work starts, heartbeat+batches_done+totals updated per batch,
# marked finished only on completion, and startup auto-resumes an
# unfinished job. Safety rules unchanged: strict re-verify before any
# delete lives in blomp_backup.service and is untouched here.
# --------------------------------------------------------------------------
TRANSFER_JOB_KEY = "__transfer_job__"
TRANSFER_HEARTBEAT_STALE = 20 * 60   # s: takeover / duplicate window
TRANSFER_RESUME_GRACE = 120          # s: deploy-overlap grace at boot
TRANSFER_MAX_RESUMES = 12            # then give up loudly, not forever
_transfer_resume_lock = threading.Lock()
_transfer_resume_pending = False


def _transfer_job_get(env=None, state=None):
    try:
        state = state or make_mail_state(env)[0]
        job = state.get_marker(TRANSFER_JOB_KEY) or {}
        return job if isinstance(job, dict) else {}
    except Exception:
        return {}


def _transfer_job_save(job, env=None, state=None):
    try:
        state = state or make_mail_state(env)[0]
        state.save_marker(TRANSFER_JOB_KEY, job)
        return True
    except Exception:
        traceback.print_exc()
        return False


def _transfer_job_claim(env=None, state=None, now=None, force=False):
    """Claim the persistent transfer job. Returns (job, claimed).
    Fresh active job (heartbeat < stale window) -> not claimed
    (duplicate run refused/merged). Stale active job -> takeover,
    keeping started_at/batches_done/totals, resumed_count+1.
    Finished/none -> new job. Job is persisted before work starts."""
    now = int(now or time.time())
    job = _transfer_job_get(env=env, state=state)
    if job.get("status") == "active":
        heartbeat = int(job.get("heartbeat_at") or 0)
        if not force and now - heartbeat < TRANSFER_HEARTBEAT_STALE:
            return job, False
        job = dict(job)
        job["heartbeat_at"] = now
        job["resumed_count"] = int(job.get("resumed_count") or 0) + 1
        job["last_resumed_at"] = now
        _transfer_job_save(job, env=env, state=state)
        logger.info("transfer job takeover job=%s resumed_count=%s "
                    "batches_done=%s", job.get("job_id"),
                    job["resumed_count"], job.get("batches_done", 0))
        return job, True
    job = {"status": "active",
           "job_id": hashlib.sha256(
               f"transfer-{now}-{threading.get_ident()}-"
               f"{os.urandom(6).hex()}".encode()
           ).hexdigest()[:12],
           "started_at": now, "heartbeat_at": now,
           "batches_done": 0, "totals": {}, "resumed_count": 0,
           "store_kind": make_mail_state(env)[1] if state is None
           else "injected"}
    _transfer_job_save(job, env=env, state=state)
    logger.info("transfer job created job=%s store=%s",
                job["job_id"], job["store_kind"])
    return job, True


def _transfer_job_heartbeat(job, env=None, state=None, now=None,
                            batch_counts=None, totals=None):
    if not job:
        return
    job["heartbeat_at"] = int(now or time.time())
    if batch_counts is not None:
        job["batches_done"] = int(job.get("batches_done") or 0) + 1
        job["last_batch"] = {k: batch_counts.get(k) for k in (
            "batch", "gmail_new", "gmail_verified", "gmail_deleted",
            "gmail_trashed", "drive_deleted", "kept_unverified",
            "freed_bytes", "pending_remaining")}
    if totals is not None:
        job["totals"] = {k: totals.get(k) for k in (
            "batches", "gmail_new", "gmail_verified", "gmail_failed",
            "drive_moved", "drive_failed", "gmail_deleted",
            "gmail_trashed", "drive_deleted", "kept_unverified",
            "delete_failed", "freed_bytes", "trashed_bytes",
            "pending_remaining", "cap_hit")}
    _transfer_job_save(job, env=env, state=state)


def _transfer_job_finish(job, env=None, state=None, now=None,
                         totals=None, error=None):
    if not job:
        return
    job["status"] = "failed" if error else "finished"
    job["finished_at"] = int(now or time.time())
    job["heartbeat_at"] = job["finished_at"]
    if totals is not None:
        _transfer_job_heartbeat(job, env=env, state=state,
                                now=job["finished_at"], totals=totals)
    if error:
        job["error"] = _short_error(str(error))
    _transfer_job_save(job, env=env, state=state)
    logger.info("transfer job %s job=%s batches_done=%s",
                job["status"], job.get("job_id"),
                job.get("batches_done", 0))


def _transfer_batch_text(batch_no, counts, totals):
    return (f"📤 Transfer batch {batch_no} sesh: copy "
            f"{counts.get('gmail_new', 0) + counts.get('drive_moved', 0)}"
            f", verified {counts.get('gmail_verified', 0)}, Google "
            f"theke delete {counts.get('gmail_deleted', 0) + counts.get('drive_deleted', 0)}"
            f", trash {counts.get('gmail_trashed', 0)}, rakha "
            f"{counts.get('kept_unverified', 0)}, jayga khali "
            f"{_human(counts.get('freed_bytes', 0))} — mot delete "
            f"{totals.get('gmail_deleted', 0) + totals.get('drive_deleted', 0)}"
            f", mot khali {_human(totals.get('freed_bytes', 0))}.")


def maybe_resume_transfer(env=None, store=None, send=None,
                          service_factory=None, state=None, now=None,
                          background=True, _seen_heartbeat=None,
                          boot=False):
    """Startup/wake check: an unfinished transfer job means the
    previous process died mid-transfer (redeploy/spin-down) ->
    resume it in background and tell the owner. Deploy overlap is
    handled by a grace window: if the heartbeat keeps moving, the
    old process is still alive and we do not start a duplicate.
    Never raises. Returns a status string."""
    global _backup_running, _transfer_resume_pending
    env = _env(env)
    try:
        job = _transfer_job_get(env=env, state=state)
        if job.get("status") != "active":
            return "none"
        now_i = int(now or time.time())
        heartbeat = int(job.get("heartbeat_at") or 0)
        if _seen_heartbeat is not None and heartbeat != _seen_heartbeat:
            return "alive-elsewhere"  # heartbeat moved: still running
        age = now_i - heartbeat
        # Boot: this process just started, so a short grace (with
        # heartbeat-moved check) is enough. Non-boot (command/wake
        # check while another process may legitimately be mid-batch):
        # only take over a truly stale heartbeat.
        min_age = TRANSFER_RESUME_GRACE if boot \
            else TRANSFER_HEARTBEAT_STALE
        if age < min_age:
            with _transfer_resume_lock:
                if _transfer_resume_pending:
                    return "deferred"
                _transfer_resume_pending = True
            def _later():
                global _transfer_resume_pending
                with _transfer_resume_lock:
                    _transfer_resume_pending = False
                maybe_resume_transfer(
                    env=env, store=store, send=send,
                    service_factory=service_factory, state=state,
                    background=background, _seen_heartbeat=heartbeat,
                    boot=boot)
            timer = threading.Timer(min_age - age + 5, _later)
            timer.daemon = True
            timer.start()
            return "deferred"
        if int(job.get("resumed_count") or 0) >= TRANSFER_MAX_RESUMES:
            _transfer_job_finish(job, env=env, state=state,
                                 error="resume limit reached")
            notify_owner("❌ Transfer bar bar majhkhane bondho hoyeche "
                         "(server restart) — auto-resume bondho korechi. "
                         "Verify chara kichu delete hoy ni. Abar "
                         "/transfer dao.", env=env, send=send)
            return "gave-up"
        with _backup_lock:
            if _backup_running:
                return "already-running"
            _backup_running = True
        logger.info("transfer resume starting job=%s batches_done=%s "
                    "heartbeat_age=%ss", job.get("job_id"),
                    job.get("batches_done", 0), age)
        notify_owner("📤 Transfer abar chalu holo (server restart "
                     "hoyechilo) — baki batch theke cholbe, verify "
                     "charai kichu delete hobe na. Progress ekhanei "
                     "janabo.", env=env, send=send)
        if background:
            threading.Thread(
                target=_run_transfer_job,
                args=(env, store, send, service_factory, state),
                kwargs={"resume": True}, daemon=True,
                name="cloud-transfer-resume").start()
        else:
            _run_transfer_job(env, store, send, service_factory,
                              state=state, resume=True)
        return "resumed"
    except Exception:
        traceback.print_exc()
        return "error"


def _progress_notify(env, send):
    """Per-account Gmail progress callback for run_backup: slot +
    counts only, never emails. Naturally throttled (once/account)."""
    def _progress(slot, stats):
        stats = stats or {}
        text = (f"📧 Slot {slot} Gmail sesh: {stats.get('new', 0)} notun, "
                f"{stats.get('failed', 0)} failed, "
                f"{stats.get('skipped', 0)} skipped")
        if stats.get("skipped_large"):
            text += f", {stats['skipped_large']} boro skip"
        if stats.get("needs_relogin"):
            text += " — 🔐 abar login lagbe"
        notify_owner(text, env=env, send=send)
    return _progress


def overflow_result_text(result):
    moved = result.get("moved") or []
    total = sum(m.get("size", 0) for m in moved)
    head = (f"🔁 Overflow check sesh: {len(moved)} file move "
            f"({_human(total)}), enabled={result.get('enabled')}")
    return head + "\n" + str(result.get("message", ""))[:3500]


# --------------------------------------------------------------------------
# Telegram cloud commands (owner-only enforcement lives in the webhook)
# --------------------------------------------------------------------------
def _not_ready_text(env, store):
    status = cbw.status(env=env, store=store)
    lines = ["☁️ Cloud ekhono puropuri ready na."]
    if status["env_missing"]:
        lines.append("Render env-e baki (name only): "
                     + ", ".join(status["env_missing"]))
    if not status["connected_google_slots"] or \
            status["connected_google_slots"] == "unknown":
        lines.append(f"Google login koro: {_public_base(env)}/login/google/1")
    lines.append("Eigulo holei /backup /mail /clouds sob cholbe.")
    return "\n".join(lines)


def _clouds_text(env, store, service_factory):
    status = cbw.status(env=env, store=store)
    watch = mail_watch_status(env, store)
    lines = ["☁️ Cloud status",
             "Google (Gmail+Drive) = source, khali kora hobe → "
             "Blomp/Dropbox/TeraBox",
             f"Google slot connected: "
             f"{status['connected_google_slots'] or 'none'}",
             f"Scheduler: {'ON' if status['scheduler_started'] else 'OFF'}",
             f"Mail watcher: "
             f"{'ON' if watch['watcher_started'] else 'OFF'} "
             f"(poll {watch['poll_seconds']}s)"]
    if status["env_missing"]:
        lines.append("Env baki (name only): "
                     + ", ".join(status["env_missing"]))
    if watch["env_missing"]:
        lines.append("Telegram/mail env baki: "
                     + ", ".join(watch["env_missing"]))
    if status["ready_for_backup"]:
        try:
            service = (service_factory or build_service)(env)
            lines.append("")
            lines.append(service.clouds_report())
        except Exception as e:
            lines.append(f"Destination report paoa jayni "
                         f"({type(e).__name__}) — pore abar try koro.")
    else:
        lines.append("Destination report env bosalei asbe.")
    return "\n".join(lines)[:4000]


def _google_text(env, store):
    by_slot = {a["slot"]: a for a in connected_accounts(env, store)}
    base = _public_base(env)
    lines = ["🔐 Google account (slot 1-50):"]
    for slot in range(1, 51):
        acc = by_slot.get(slot)
        if acc:
            lines.append(f"  Slot {slot}: ✅ {acc.get('email', '')}")
        else:
            lines.append(f"  Slot {slot}: ❌ login hoy ni — "
                         f"{base}/login/google/{slot}")
    lines.append("Notun mail ashle Telegram-e nije thekei dekhabe 📧")
    return "\n".join(lines)


def _mail_text(env, store, http, arg):
    accounts = connected_accounts(env, store)
    if not accounts:
        return ("📧 Kono Google account connected na.\n"
                f"Age login koro: {_public_base(env)}/login/google/1")
    if _missing(env, ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"]):
        return _not_ready_text(env, store)
    try:
        count = max(1, min(20, int(arg))) if str(arg).isdigit() else 10
    except Exception:
        count = 10
    mails, errors = latest_mails(env=env, store=store, http=http,
                                 per_account=max(1, count // len(accounts) + 1))
    if not mails:
        text = "📧 Inbox-e mail paoa jayni."
    else:
        parts = [f"📧 Latest mail ({min(count, len(mails))}ta):"]
        for meta in mails[:count]:
            when = _fmt_time_ms(meta["internal_date_ms"])
            parts.append(f"\n• {meta.get('subject', '')}\n"
                         f"  From: {meta.get('sender', '')}\n"
                         f"  Account: {meta.get('account', '')}"
                         + (f"\n  {when}" if when else ""))
        text = "\n".join(parts)
    if errors:
        text += "\n⚠️ " + "; ".join(errors)
    return text[:4000]


def _run_backup_job(env, store, send, service_factory, state=None):
    global _backup_running
    # interrupted-backup marker: cleared after result notify below;
    # if the process dies mid-run, startup check warns the owner
    _backup_marker_set(env=env, state=state)
    try:
        service = (service_factory or build_service)(env)
        # progress kwarg only when the service accepts it (fakes in
        # tests may not); never retry a real run on TypeError
        import inspect
        if "progress" in inspect.signature(service.run_backup).parameters:
            backup = service.run_backup(
                progress=_progress_notify(env, send))
        else:
            backup = service.run_backup()
        drive = None
        try:
            drive = service.transfer_google_drive()
        except Exception as e:
            traceback.print_exc()  # full detail -> Render logs only
            notify_owner(f"⚠️ Drive transfer-e somossa: {_short_error(e)}\n"
                         "Gmail backup hoyeche, Google original rakha ache.",
                         env=env, send=send)
        text = backup_result_text(backup, drive, base=_public_base(env))
        notify_owner(text, env=env, send=send)
        maybe_notify_storage_alerts(env=env, service=service, send=send)
        return text
    except Exception as e:
        traceback.print_exc()  # full detail -> Render logs only
        text = (f"❌ Backup failed: {_short_error(e)}\n"
                "Kichu delete hoy ni. /clouds diye status dekho.")
        notify_owner(text, env=env, send=send)
        return text
    finally:
        _backup_marker_clear(env=env, state=state)
        with _backup_lock:
            _backup_running = False


def _backup_command(env, store, send, service_factory, background,
                    state=None):
    global _backup_running
    status = cbw.status(env=env, store=store)
    if not status["ready_for_backup"] or \
            not connected_accounts(env, store):
        return _not_ready_text(env, store)
    with _backup_lock:
        if _backup_running:
            return "⏳ Backup already cholche — sesh hole Telegram-e janabo."
        _backup_running = True
    if background:
        threading.Thread(target=_run_backup_job,
                         args=(env, store, send, service_factory, state),
                         daemon=True, name="cloud-backup-now").start()
        return ("▶️ Backup chalu korechi (Gmail + Drive → je cloud-e "
                "beshi free jayga). Sesh hole ekhanei result janabo.")
    return _run_backup_job(env, store, send, service_factory, state=state)


def transfer_result_text(result, base=None):
    r = result or {}
    lines = ["📤 Transfer sesh (copy → verify → Google theke delete):",
             f"Batch: {r.get('batches', 0)}ta",
             f"Gmail: {r.get('gmail_new', 0)} notun copy, "
             f"{r.get('gmail_verified', 0)} verified, "
             f"{r.get('gmail_failed', 0)} failed (rakha ache)",
             f"Drive: {r.get('drive_moved', 0)} file copy+verified, "
             f"{r.get('drive_failed', 0)} failed (rakha ache)",
             f"🗑️ Google theke delete: Gmail "
             f"{r.get('gmail_deleted', 0)}ta, Drive "
             f"{r.get('drive_deleted', 0)}ta — pray "
             f"{_human(r.get('freed_bytes', 0))} jayga khali holo"]
    if r.get("gmail_trashed"):
        lines.append(
            f"♻️ Gmail {r['gmail_trashed']}ta trash-e geche "
            f"({_human(r.get('trashed_bytes', 0))}) — permanent delete "
            "permission nai bole; trash khali holei jayga free hobe. "
            "Slot abar login korle permanent delete hobe.")
    for slot in sorted((r.get("per_slot") or {}),
                       key=lambda x: (x is None, x)):
        st = r["per_slot"][slot]
        lines.append(
            f"  Slot {slot}: Gmail delete {st.get('gmail_deleted', 0)}"
            f"/trash {st.get('gmail_trashed', 0)}, Drive delete "
            f"{st.get('drive_deleted', 0)}, rakha {st.get('kept', 0)}, "
            f"khali {_human(st.get('freed_bytes', 0))}")
    kept = (r.get("kept_unverified", 0)
            + r.get("kept_no_gmail_id", 0))
    if kept:
        lines.append(f"⚠️ {kept}ta delete hoy ni — destination copy "
                     "verify hoy ni bole Google-ei rakha ache.")
    if r.get("delete_failed"):
        lines.append(f"⚠️ {r['delete_failed']}ta delete fail — "
                     "original rakha ache, porer /transfer-e abar try "
                     "hobe.")
        if r.get("first_delete_error"):
            lines.append("Prothom delete error: "
                         + _short_error(str(r["first_delete_error"])))
    if r.get("skipped_large"):
        lines.append(f"⚠️ {r['skipped_large']}ta boro mail/file skip "
                     "(50MB-r beshi) — original Google-ei ache.")
    if r.get("needs_relogin"):
        lines.append("🔐 Abar login lagbe slot: "
                     + ", ".join(str(x) for x in r["needs_relogin"])
                     + (f" — {base}/login/google/<slot>" if base else ""))
    if r.get("cap_hit") or r.get("pending_remaining"):
        lines.append("ℹ️ Aro baki ache — abar /transfer dile porer "
                     "batch cholbe (duplicate hobe na).")
    else:
        lines.append("✅ Ei muhurte transfer korar moto ar kichu baki "
                     "nai.")
    return "\n".join(lines)[:4000]


def _run_transfer_job(env, store, send, service_factory, state=None,
                      job=None, resume=False):
    global _backup_running
    _backup_marker_set(env=env, state=state)
    if job is None:
        job, claimed = _transfer_job_claim(env=env, state=state,
                                           force=resume)
        if not claimed:
            logger.info("transfer run refused: job %s already active "
                        "(fresh heartbeat)", job.get("job_id"))
            with _backup_lock:
                _backup_running = False
            _backup_marker_clear(env=env, state=state)
            return ("⏳ Transfer already cholche — sesh hole "
                    "Telegram-e janabo.")
    logger.info("transfer %s job=%s batches_done=%s",
                "resumed" if resume else "started", job.get("job_id"),
                job.get("batches_done", 0))
    last_heartbeat = [0]

    def _account_progress(slot, stats):
        # heartbeat at most once a minute during long batches
        if time.time() - last_heartbeat[0] >= 60:
            last_heartbeat[0] = time.time()
            _transfer_job_heartbeat(job, env=env, state=state)
        _progress_notify(env, send)(slot, stats)

    def _batch_progress(batch_no, counts, totals):
        _transfer_job_heartbeat(job, env=env, state=state,
                                batch_counts=counts, totals=totals)
        last_heartbeat[0] = time.time()
        logger.info("transfer batch %s progress sent job=%s "
                    "batches_done=%s", batch_no, job.get("job_id"),
                    job.get("batches_done"))
        notify_owner(_transfer_batch_text(batch_no, counts, totals),
                     env=env, send=send)

    try:
        service = (service_factory or build_service)(env)
        import inspect
        kwargs = {}
        params = inspect.signature(service.run_transfer).parameters
        if "progress" in params:
            kwargs["progress"] = _account_progress
        if "batch_progress" in params:
            kwargs["batch_progress"] = _batch_progress
        result = service.run_transfer(**kwargs)
        _transfer_job_finish(job, env=env, state=state, totals=result)
        text = transfer_result_text(result, base=_public_base(env))
        notify_owner(text, env=env, send=send)
        maybe_notify_storage_alerts(env=env, service=service, send=send)
        return text
    except Exception as e:
        traceback.print_exc()
        logger.exception("transfer job error job=%s", job.get("job_id"))
        # Job stays ACTIVE so the next startup/wake auto-resumes;
        # heartbeat backdated past the grace window so takeover is
        # not blocked for the full stale window, resume cap prevents
        # a forever loop. Nothing unverified was deleted.
        job["last_error"] = _short_error(e)
        _transfer_job_heartbeat(
            job, env=env, state=state,
            now=int(time.time()) - TRANSFER_RESUME_GRACE - 1)
        text = (f"❌ Transfer majhkhane bondho: {_short_error(e)}\n"
                "Verify chara kichu delete hoy ni. Server abar chalu "
                "hole transfer nijei resume hobe; /clouds diye "
                "status dekho.")
        notify_owner(text, env=env, send=send)
        return text
    finally:
        _backup_marker_clear(env=env, state=state)
        with _backup_lock:
            _backup_running = False


def _transfer_command(env, store, send, service_factory, background,
                      state=None):
    """Owner-only (webhook enforces): /transfer IS the owner's
    explicit approval to delete Google originals after complete,
    verified transfer (2026-12-31)."""
    global _backup_running
    status = cbw.status(env=env, store=store)
    if not status["ready_for_backup"] or \
            not connected_accounts(env, store):
        return _not_ready_text(env, store)
    with _backup_lock:
        if _backup_running:
            return ("⏳ Backup/transfer already cholche — sesh hole "
                    "Telegram-e janabo.")
        _backup_running = True
    # Persist the job BEFORE work starts: if this process dies
    # (redeploy/spin-down), startup auto-resumes from Neon state.
    job, claimed = _transfer_job_claim(env=env, state=state)
    if not claimed:
        with _backup_lock:
            _backup_running = False
        return (f"⏳ Transfer already cholche (batch "
                f"{job.get('batches_done', 0)} sesh) — progress + "
                "result Telegram-ei janabo.")
    if background:
        threading.Thread(target=_run_transfer_job,
                         args=(env, store, send, service_factory, state),
                         kwargs={"job": job},
                         daemon=True, name="cloud-transfer-now").start()
        return ("📤 Transfer chalu korechi: age copy, tarpor verify, "
                "verify thik holei Google theke delete — jayga khali "
                "hobe, notun mail asbe. Proti batch-e progress + "
                "final result ekhanei janabo. Server restart holeo "
                "transfer nijei abar chalu hobe.")
    return _run_transfer_job(env, store, send, service_factory,
                             state=state, job=job)



def _run_overflow_job(env, send, service_factory):
    try:
        service = (service_factory or build_service)(env)
        result = service.overflow_check()
        text = overflow_result_text(result)
        notify_owner(text, env=env, send=send)
        return text
    except Exception as e:
        traceback.print_exc()  # full detail -> Render logs only
        text = f"❌ Overflow check failed: {_short_error(e)}"
        notify_owner(text, env=env, send=send)
        return text


def handle_cloud_command(cmd, arg="", env=None, store=None, http=None,
                         send=None, service_factory=None, background=True,
                         state=None):
    """Return (text, keyboard|None). Owner check is the caller's job.
    Never raises for expected states; never includes secret values."""
    env = _env(env)
    # A connected account may have appeared since boot (OAuth callback
    # also triggers this); cheap flag-guarded attempt, failures ignored.
    try:
        start_mail_watcher_if_configured(env=env, store=store, http=http,
                                         send=send, state=state)
    except Exception:
        pass
    if cmd == "/cloudhelp":
        return HELP_CLOUD, cloud_menu_keyboard()
    if cmd == "/transfermail":
        return _transfermail_command(env, store, arg)
    if cmd == "/automail":
        return _automail_command(env, store, state, arg)
    if cmd == "/clouds":
        return _clouds_text(env, store, service_factory), \
            cloud_menu_keyboard()
    if cmd == "/google":
        return _google_text(env, store), None
    if cmd == "/mail":
        return _mail_text(env, store, http, arg), None
    if cmd == "/backup":
        return _backup_command(env, store, send, service_factory,
                               background, state=state), None
    if cmd == "/transfer":
        return _transfer_command(env, store, send, service_factory,
                                 background, state=state), None
    if cmd == "/overflow":
        status = cbw.status(env=env, store=store)
        if not status["ready_for_backup"]:
            return _not_ready_text(env, store), None
        if background:
            threading.Thread(target=_run_overflow_job,
                             args=(env, send, service_factory),
                             daemon=True, name="cloud-overflow-now").start()
            return ("🔁 Overflow check chalu korechi — kono cloud 85%+ "
                    "full hole beshi-free cloud-e transfer hobe. "
                    "Result ekhanei janabo."), None
        return _run_overflow_job(env, send, service_factory), None
    if cmd in ("/storage", "/alerts", "/report"):
        status = cbw.status(env=env, store=store)
        if not status["ready_for_backup"]:
            return _not_ready_text(env, store), None
        try:
            service = (service_factory or build_service)(env)
            if cmd == "/storage":
                text = service.clouds_report()
                alerts = service.storage_alerts()
                if alerts:
                    text += "\n\n" + "\n".join(alerts)
                return text[:4000], None
            if cmd == "/alerts":
                alerts = service.storage_alerts()
                return ("\n".join(alerts) if alerts
                        else "✅ Storage OK, kono alert nai."), None
            return service.daily_report()[:4000], None
        except Exception as e:
            return (f"⚠️ Report paoa jayni ({type(e).__name__}) — "
                    "cloud connection check kore abar try koro."), None
    return HELP_CLOUD, cloud_menu_keyboard()


# --------------------------------------------------------------------------
# Mail-account transfer: copy ALL mail + Drive files slot -> slot.
#
# Honest limits: Google has NO account-ownership transfer and NO API to
# close an account. This copies everything (dedupe in Neon, re-runs are
# safe), optionally auto-copies new arrivals at the old account, and the
# final report gives the owner the manual last steps (Gmail forwarding
# in the old account, then he may close it himself). NOTHING is ever
# deleted from the old account here; deletion stays behind the separate
# APPROVE_CLEANUP owner-approval gate.
# --------------------------------------------------------------------------
DRIVE_BASE = "https://www.googleapis.com/drive/v3"
DRIVE_UPLOAD = "https://www.googleapis.com/upload/drive/v3/files"
KEEP_LABELS = {"INBOX", "UNREAD", "STARRED", "IMPORTANT"}
_transfer_running = set()
_transfer_lock = threading.Lock()


def _slot_account(env, store, slot):
    for account in connected_accounts(env, store):
        if int(account.get("slot") or 0) == int(slot):
            return account
    return None


def get_transfer_pairs(state):
    marker = state.get_marker("__transfer_pairs__") or {}
    return list(marker.get("pairs") or [])


def set_auto_copy(state, from_slot, to_slot, from_email, to_email, enabled):
    pairs = [p for p in get_transfer_pairs(state)
             if not (p.get("from_slot") == from_slot
                     and p.get("to_slot") == to_slot)]
    pairs.append({"from_slot": from_slot, "to_slot": to_slot,
                  "from_email": from_email, "to_email": to_email,
                  "auto_copy": bool(enabled)})
    state.save_marker("__transfer_pairs__", {"pairs": pairs})
    return pairs


def _gmail_list_all(http, token, query=""):
    """All message ids (paginated). Quota: list is cheap; get+import
    dominate, so big mailboxes take a while — progress is reported."""
    ids, page_token = [], None
    while True:
        params = {"maxResults": "100"}
        if query:
            params["q"] = query
        if page_token:
            params["pageToken"] = page_token
        r = http.get(f"{GMAIL_BASE}/messages",
                     headers={"Authorization": f"Bearer {token}"},
                     params=params, timeout=60)
        if r.status_code != 200:
            from blomp_backup.google_errors import google_http_error
            raise google_http_error("Gmail list", r)
        data = r.json()
        ids += [m["id"] for m in (data.get("messages") or [])]
        page_token = data.get("nextPageToken")
        if not page_token:
            return ids


def _message_id_header(raw_b64):
    """Message-ID from raw RFC822 (base64url) for cross-account dedupe."""
    try:
        import base64 as _b64
        raw = _b64.urlsafe_b64decode(raw_b64 + "=" * (-len(raw_b64) % 4))
        for line in raw.split(b"\n")[:60]:
            if line.lower().startswith(b"message-id:"):
                return line.split(b":", 1)[1].strip().decode(
                    "utf-8", "ignore").strip("<> ")
    except Exception:
        pass
    return ""


def copy_one_message(http, env, src, dst, message_id, state,
                     src_token=None, dst_token=None):
    """Copy one mail src -> dst. Returns copied|skipped. Raises on API
    failure (claim released so a re-run retries it)."""
    src_token = src_token or _access_token(http, env, src)
    dst_token = dst_token or _access_token(http, env, dst)
    r = http.get(f"{GMAIL_BASE}/messages/{message_id}",
                 headers={"Authorization": f"Bearer {src_token}"},
                 params={"format": "raw"}, timeout=60)
    if r.status_code != 200:
        from blomp_backup.google_errors import google_http_error
        raise google_http_error("Gmail get raw", r)
    data = r.json()
    raw = data.get("raw") or ""
    if not raw:
        raise RuntimeError("Gmail raw message empty")
    dedupe_id = _message_id_header(raw) or message_id
    claim_key = (f"transfer:{(src.get('email') or '').lower()}"
                 f"->{(dst.get('email') or '').lower()}")
    if not state.claim(claim_key, dedupe_id):
        return "skipped"
    labels = [l for l in (data.get("labelIds") or []) if l in KEEP_LABELS]
    try:
        r = http.post(f"{GMAIL_BASE}/messages/import",
                      headers={"Authorization": f"Bearer {dst_token}"},
                      params={"internalDateSource": "dateHeader",
                              "neverMarkSpam": "true"},
                      json={"raw": raw, "labelIds": labels}, timeout=60)
        if r.status_code not in (200, 201):
            from blomp_backup.google_errors import google_http_error
            raise google_http_error("Gmail import", r)
    except Exception:
        state.release(claim_key, dedupe_id)
        raise
    return "copied"


def _drive_copy_all(http, env, src, dst, state, notify=None):
    """Copy Drive files src -> dst (download + multipart upload; the
    destination account becomes owner of the copies). Google-native
    docs arrive as exported PDF/PNG. Dedupe by source file id."""
    from blomp_backup.config import GoogleAccount
    from blomp_backup.google_source import GoogleDriveSource
    cid = str(env.get("GOOGLE_CLIENT_ID", "")).strip()
    secret = str(env.get("GOOGLE_CLIENT_SECRET", ""))
    src_acc = GoogleAccount(src["slot"], src.get("email", ""), cid, secret,
                            src["refresh_token"])
    source = GoogleDriveSource(src_acc, http=http)
    dst_token = _access_token(http, env, dst)
    claim_key = (f"transfer-drive:{(src.get('email') or '').lower()}"
                 f"->{(dst.get('email') or '').lower()}")
    copied = skipped = failed = 0
    for f in source.list_files():
        if not state.claim(claim_key, f["id"]):
            skipped += 1
            continue
        try:
            data = source.download(f["id"], f["mime"])
            name = f["name"]
            mime = f["mime"]
            if mime.startswith("application/vnd.google-apps."):
                mime = "image/png" if mime.endswith("drawing") \
                    else "application/pdf"
                if "." not in name:
                    name += ".png" if mime == "image/png" else ".pdf"
            boundary = "muse-transfer-boundary"
            meta = json.dumps({"name": name, "mimeType": mime})
            body = (f"--{boundary}\r\nContent-Type: application/json; "
                    f"charset=UTF-8\r\n\r\n{meta}\r\n--{boundary}\r\n"
                    f"Content-Type: {mime}\r\n\r\n").encode() + data + \
                   f"\r\n--{boundary}--".encode()
            r = http.post(DRIVE_UPLOAD,
                          headers={"Authorization": f"Bearer {dst_token}",
                                   "Content-Type":
                                       f"multipart/related; "
                                       f"boundary={boundary}"},
                          params={"uploadType": "multipart"},
                          data=body, timeout=600)
            if r.status_code not in (200, 201):
                from blomp_backup.google_errors import google_http_error
                raise google_http_error("Drive upload", r)
            copied += 1
        except Exception:
            state.release(claim_key, f["id"])
            failed += 1
    return {"drive_copied": copied, "drive_skipped": skipped,
            "drive_failed": failed}


def transfer_final_text(src, dst, report):
    return (
        f"✅ Mail transfer sesh: {src.get('email', '')} → "
        f"{dst.get('email', '')}\n"
        f"Mail: {report['copied']} copy, {report['skipped']} skipped "
        f"(agei chilo), {report['failed']} failed\n"
        f"Drive: {report.get('drive_copied', 0)} copy, "
        f"{report.get('drive_skipped', 0)} skipped, "
        f"{report.get('drive_failed', 0)} failed\n"
        "Purono account theke kichui delete kori ni.\n\n"
        "Sesh kaj gulo tomar hate (Google API diye account bondho/"
        "transfer hoy na):\n"
        "1. Purono Gmail-e Settings → Forwarding → notun mail-e "
        "forward chalu koro, ba /automail diye auto-copy chalu rakho.\n"
        "2. Notun mail-e sob esheche kina check koro.\n"
        "3. Sob thik thakle purono account tumi nije bondho korte "
        "paro (Google Account → Data & privacy → Delete account).")


def run_mail_transfer(env=None, store=None, http=None, send=None,
                      state=None, from_slot=None, to_slot=None,
                      progress_every=50):
    """Copy all mail + Drive files between connected slots. Blocking —
    call in a background thread. Never deletes anything. Never raises
    for expected states; returns report dict."""
    env = _env(env)
    http = _http(env, http)
    state = state or make_mail_state(env)[0]
    src = _slot_account(env, store, from_slot)
    dst = _slot_account(env, store, to_slot)
    report = {"copied": 0, "skipped": 0, "failed": 0,
              "drive_copied": 0, "drive_skipped": 0, "drive_failed": 0}
    if src is None or dst is None or from_slot == to_slot:
        report["error"] = "both slots must be connected and different"
        return report
    notify_owner(f"📬 Mail transfer chalu: {src.get('email', '')} → "
                 f"{dst.get('email', '')}\nSob mail + Drive file copy "
                 "hocche. Purono account theke kichu delete hobe na.",
                 env=env, send=send)
    try:
        src_token = _access_token(http, env, src)
        dst_token = _access_token(http, env, dst)
        ids = _gmail_list_all(http, src_token)
        notify_owner(f"📬 Mot {len(ids)}ta mail paoa geche — copy cholche…",
                     env=env, send=send)
        for i, mid in enumerate(ids, 1):
            try:
                outcome = copy_one_message(http, env, src, dst, mid, state,
                                           src_token, dst_token)
                report[outcome] += 1
            except Exception:
                report["failed"] += 1
            if progress_every and i % progress_every == 0 and i < len(ids):
                notify_owner(f"📬 Transfer progress: {i}/{len(ids)} mail "
                             f"({report['copied']} copy, "
                             f"{report['skipped']} skipped, "
                             f"{report['failed']} failed)",
                             env=env, send=send)
    except Exception as e:
        report["error"] = type(e).__name__
        notify_owner(f"❌ Mail transfer-e somossa ({type(e).__name__}) — "
                     f"ekhon porjonto {report['copied']}ta copy hoyeche, "
                     "kichu delete hoy ni. Abar /transfermail dile "
                     "baki gulo copy hobe (duplicate hobe na).",
                     env=env, send=send)
        return report
    try:
        report.update(_drive_copy_all(http, env, src, dst, state))
    except Exception as e:
        report["drive_error"] = type(e).__name__
    notify_owner(transfer_final_text(src, dst, report), env=env, send=send)
    return report


def start_transfer_background(from_slot, to_slot, env=None, store=None,
                              http=None, send=None, state=None):
    """Start transfer in a thread (after owner confirm). Returns text."""
    env = _env(env)
    src = _slot_account(env, store, from_slot)
    dst = _slot_account(env, store, to_slot)
    if src is None or dst is None or from_slot == to_slot:
        return ("⚠️ Transfer chalu hoy ni — duita slot-ei Google login "
                "thakte hobe, ar slot duita alada hote hobe. /google "
                "diye dekho.")
    pair = (from_slot, to_slot)
    with _transfer_lock:
        if pair in _transfer_running:
            return "⏳ Ei transfer already cholche — sesh hole janabo."
        _transfer_running.add(pair)

    def _job():
        try:
            run_mail_transfer(env=env, store=store, http=http, send=send,
                              state=state, from_slot=from_slot,
                              to_slot=to_slot)
        finally:
            with _transfer_lock:
                _transfer_running.discard(pair)

    threading.Thread(target=_job, daemon=True,
                     name="mail-transfer").start()
    return (f"▶️ Transfer chalu: {src.get('email', '')} → "
            f"{dst.get('email', '')}\nProgress + final report ekhanei "
            "asbe. Purono account theke kichu delete hobe na.")


def _parse_slots(arg):
    parts = str(arg or "").split()
    if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    from_slot, to_slot = int(parts[0]), int(parts[1])
    if not (1 <= from_slot <= 50 and 1 <= to_slot <= 50) \
            or from_slot == to_slot:
        return None
    return from_slot, to_slot, parts[2:] if len(parts) > 2 else []


def _transfermail_command(env, store, arg):
    parsed = _parse_slots(arg)
    if parsed is None:
        return ("Babohar: /transfermail <from_slot> <to_slot>\n"
                "Example: /transfermail 1 2\n/google diye slot dekho."), None
    from_slot, to_slot, _ = parsed
    src = _slot_account(env, store, from_slot)
    dst = _slot_account(env, store, to_slot)
    if src is None or dst is None:
        return ("⚠️ Duita slot-ei Google login thakte hobe.\n"
                + _google_text(env, store)), None
    text = (f"📬 Mail transfer confirm koro:\n"
            f"From: slot {from_slot} — {src.get('email', '')}\n"
            f"To: slot {to_slot} — {dst.get('email', '')}\n\n"
            "Sob mail + Drive file copy hobe notun account-e. "
            "Purono account theke kichui delete hobe na, account-o "
            "bondho hobe na (Google API diye seta hoy na — seshe "
            "manual step janiye dibo).")
    keyboard = {"inline_keyboard": [[
        {"text": "✅ Ha, transfer chalu koro",
         "callback_data": f"cloud_transfer_approve:{from_slot}:{to_slot}"},
        {"text": "❌ Na, batil",
         "callback_data": "cloud_transfer_reject:0:0"}]]}
    return text, keyboard


def _automail_command(env, store, state, arg):
    parsed = _parse_slots(arg)
    if parsed is None or not parsed[2] or \
            parsed[2][0].lower() not in ("on", "off"):
        return ("Babohar: /automail <from_slot> <to_slot> on|off\n"
                "Example: /automail 1 2 on — slot 1-e notun mail "
                "ashle slot 2-te auto-copy hobe."), None
    from_slot, to_slot, rest = parsed
    src = _slot_account(env, store, from_slot)
    dst = _slot_account(env, store, to_slot)
    if src is None or dst is None:
        return ("⚠️ Duita slot-ei Google login thakte hobe.\n"
                + _google_text(env, store)), None
    enabled = rest[0].lower() == "on"
    state = state or make_mail_state(env)[0]
    set_auto_copy(state, from_slot, to_slot, src.get("email", ""),
                  dst.get("email", ""), enabled)
    return (f"{'✅ Auto-copy ON' if enabled else '⏸ Auto-copy OFF'}: "
            f"{src.get('email', '')} → {dst.get('email', '')}\n"
            + ("Purono mail-e notun mail ashle Telegram-e dekhabe + "
               "notun mail-e copy hoye jabe." if enabled else
               "Notun mail shudhu Telegram-e dekhabe, copy hobe na.")), None


def _maybe_auto_copy(env, store, http, send, state, account, meta):
    """If owner enabled /automail for this account, copy the new mail
    to the destination account too. Never raises, never deletes."""
    try:
        for pair in get_transfer_pairs(state):
            if not pair.get("auto_copy"):
                continue
            if int(pair.get("from_slot") or 0) != int(account.get("slot") or 0):
                continue
            dst = _slot_account(env, store, pair.get("to_slot"))
            if dst is None:
                continue
            outcome = copy_one_message(http, env, account, dst,
                                       meta["id"], state)
            if outcome == "copied":
                notify_owner(f"📬 Auto-copy: notun mail-ta "
                             f"{dst.get('email', '')}-te copy hoye geche.",
                             env=env, send=send)
    except Exception as e:
        notify_owner(f"⚠️ Auto-copy hoy ni ({type(e).__name__}) — mail "
                     "purono account-ei ache, /transfermail dile copy "
                     "hobe.", env=env, send=send)
