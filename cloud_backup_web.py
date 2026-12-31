"""Cloud-backup web integration for the existing muse-ai-backend service.

Google (Gmail + Drive) is the SOURCE to empty, never a destination;
destinations are Blomp/Dropbox/TeraBox (most free space wins). This module
only adds, inside the existing stdlib http.server app:

  GET /api/clouds/status     env present/missing NAMES only, never values
  GET /login/google/<1-5>    302 to Google consent (503 until env is set)
  GET /oauth/callback        code exchange; refresh token stored encrypted

Token persistence: Render's free filesystem is ephemeral (lost on spin-down
and redeploy), so tokens.json would NOT survive. When DATABASE_URL is set,
encrypted tokens are stored in Neon Postgres via the same HTTP-SQL pattern
app.py/income_cloud.py already use (table cloud_google_tokens). The file
store is only a local-dev fallback and is flagged as ephemeral in status.

Isolation: every blomp_backup import is lazy and wrapped by the caller in
app.py (try/except), so backup code can never break shop/orders/income/
telegram routes. The scheduler stays OFF unless all required env vars are
present AND (CLOUD_BACKUP_ENABLED=1 OR at least one Google account is
connected). It never long-polls Telegram: the existing bot receiver owns
that; scheduler runs with bot=None. Originals are deleted only behind the
owner-approval gate already in blomp_backup.service (APPROVE_CLEANUP=0
default is untouched).
"""
import base64, hashlib, html, json, os, threading, time
import urllib.parse, urllib.request

REQUIRED_LOGIN_ENV = ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
                      "PUBLIC_BASE_URL", "TOKEN_ENCRYPTION_KEY"]
REQUIRED_BACKUP_ENV = REQUIRED_LOGIN_ENV + ["BLOMP1_EMAIL",
                                            "BLOMP1_ACCESS_KEY",
                                            "BLOMP1_SECRET_KEY"]
OPTIONAL_ENV = ["DATABASE_URL", "OVERFLOW_ENABLED", "CLOUD_BACKUP_ENABLED",
                "DROPBOX1_REFRESH_TOKEN", "TERABOX_ENABLED"]

_scheduler_started = False
_scheduler_lock = threading.Lock()


def _env(env=None):
    return os.environ if env is None else env


def _present(env, names):
    return [n for n in names if str(env.get(n, "")).strip()]


def _missing(env, names):
    return [n for n in names if not str(env.get(n, "")).strip()]


def normalize_encryption_key(raw):
    """Return a valid Fernet key. Render's generated TOKEN_ENCRYPTION_KEY
    may be an arbitrary string, not a Fernet key; derive one from it
    deterministically instead of crashing on first login."""
    raw = str(raw or "").strip()
    try:
        if len(base64.urlsafe_b64decode(raw.encode())) == 32:
            return raw
    except Exception:
        pass
    return base64.urlsafe_b64encode(
        hashlib.sha256(raw.encode()).digest()).decode()


def _neon_sql_factory(database_url):
    def _sql(query, params=None):
        host = urllib.parse.urlparse(database_url).hostname
        req = urllib.request.Request(
            f"https://{host}/sql",
            data=json.dumps({"query": query,
                             "params": params or []}).encode(),
            headers={"Content-Type": "application/json",
                     "Neon-Connection-String": database_url})
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read() or b"{}")
    return _sql


class NeonTokenStore:
    """TokenStore-compatible store backed by Neon Postgres (HTTP SQL,
    parameterized). Only Fernet-encrypted refresh tokens are stored."""
    TABLE = "cloud_google_tokens"

    def __init__(self, database_url="", key="", sql=None):
        self.sql = sql or _neon_sql_factory(database_url)
        self.key = normalize_encryption_key(key)
        self._ready = False

    def _ensure(self):
        if not self._ready:
            self.sql(f"CREATE TABLE IF NOT EXISTS {self.TABLE} "
                     "(slot TEXT PRIMARY KEY, data JSONB, "
                     "updated_at TIMESTAMPTZ DEFAULT now())")
            self._ready = True

    def save_account(self, slot, email, refresh_token, scopes=None):
        from blomp_backup.google_login import SCOPES, encrypt_token, MAX_SLOTS
        slot = int(slot)
        if not 1 <= slot <= MAX_SLOTS:
            raise ValueError(f"slot must be 1-{MAX_SLOTS}")
        self._ensure()
        data = {"email": email,
                "refresh_token_enc": encrypt_token(refresh_token, self.key),
                "scopes": scopes or SCOPES,
                "updated_at": int(time.time())}
        self.sql(f"INSERT INTO {self.TABLE} (slot,data) VALUES ($1,$2::jsonb) "
                 "ON CONFLICT (slot) DO UPDATE SET data=$2::jsonb, "
                 "updated_at=now()", [str(slot), json.dumps(data)])
        return {"slot": slot, "email": email}

    def _rows(self):
        self._ensure()
        rows = self.sql(f"SELECT slot,data FROM {self.TABLE}").get("rows") or []
        out = {}
        for r in rows:
            data = r.get("data")
            if isinstance(data, str):
                data = json.loads(data)
            if isinstance(data, dict):
                out[str(r.get("slot"))] = data
        return out

    def get_account(self, slot):
        from blomp_backup.google_login import decrypt_token
        rec = self._rows().get(str(int(slot)))
        if not rec:
            return None
        return {"slot": int(slot), "email": rec.get("email", ""),
                "refresh_token": decrypt_token(rec["refresh_token_enc"],
                                               self.key),
                "scopes": rec.get("scopes", []),
                "updated_at": rec.get("updated_at")}

    def list_accounts(self):
        out = []
        for slot in sorted(self._rows(), key=int):
            try:
                acc = self.get_account(int(slot))
                if acc:
                    out.append(acc)
            except Exception:
                rec = self._rows()[slot]
                out.append({"slot": int(slot), "email": rec.get("email", ""),
                            "refresh_token": "", "error": "decrypt failed"})
        return out

    def connected_slots(self):
        return sorted(int(s) for s in self._rows())

    def remove_account(self, slot):
        self._ensure()
        self.sql(f"DELETE FROM {self.TABLE} WHERE slot=$1", [str(int(slot))])


def make_store(env=None):
    """Neon store when DATABASE_URL is set, else ephemeral file fallback."""
    env = _env(env)
    key = normalize_encryption_key(env.get("TOKEN_ENCRYPTION_KEY", ""))
    if str(env.get("DATABASE_URL", "")).strip():
        return NeonTokenStore(env["DATABASE_URL"].strip(), key=key), "neon-postgres"
    from blomp_backup.google_login import TokenStore
    return TokenStore(env.get("GOOGLE_TOKENS_FILE", "tokens.json"),
                      key=key), "ephemeral-file"


def status(env=None, store=None):
    """No-secrets status: env NAMES present/missing, never values."""
    env = _env(env)
    token_store_kind = ("neon-postgres"
                        if str(env.get("DATABASE_URL", "")).strip()
                        else "ephemeral-file")
    connected = []
    connected_known = True
    try:
        store = store or make_store(env)[0]
        if hasattr(store, "connected_slots"):
            connected = store.connected_slots()
        else:
            connected = [a["slot"] for a in store.list_accounts()]
    except Exception:
        connected_known = False
    try:
        import cryptography  # noqa: F401
        encryption = "fernet"
    except Exception:
        encryption = "unavailable (cryptography missing)"
    try:
        import cloud_telegram
        mail_watch = cloud_telegram.mail_watch_status(env, store)
    except Exception:
        mail_watch = {"watcher_started": False,
                      "env_missing": ["TG_TOKEN", "TG_CHAT"],
                      "ready": False}
    return {
        "service": "cloud-backup",
        "mail_watch": mail_watch,
        "flow": "Google (Gmail+Drive) is SOURCE -> Blomp/Dropbox/TeraBox",
        "ready_for_google_login": not _missing(env, REQUIRED_LOGIN_ENV),
        "ready_for_backup": not _missing(env, REQUIRED_BACKUP_ENV),
        "env_present": _present(env, REQUIRED_BACKUP_ENV + OPTIONAL_ENV),
        "env_missing": _missing(env, REQUIRED_BACKUP_ENV),
        "token_store": token_store_kind,
        "token_store_survives_restart": token_store_kind == "neon-postgres",
        "token_encryption": encryption,
        "connected_google_slots": connected if connected_known else "unknown",
        "scheduler_started": _scheduler_started,
        "login_links": [f"/login/google/{i}" for i in range(1, 6)],
        "note": "Values are never shown. Originals deleted only after "
                "owner approval + verified transfer.",
    }


def _json(code, data):
    return code, "application/json", json.dumps(data), {}


def _html(code, body):
    return code, "text/html; charset=utf-8", body, {}


def handle_get(path, query=None, env=None, store=None, http=None):
    """Return (code, content_type, body, headers). Never raises for
    expected states (missing env, bad slot, Google error)."""
    env = _env(env)
    query = query or {}
    if path == "/api/clouds/status":
        return _json(200, status(env=env, store=store))

    if path.startswith("/login/google/"):
        tail = path.rsplit("/", 1)[-1]
        if not tail.isdigit() or not 1 <= int(tail) <= 5:
            return _json(400, {"error": "slot must be 1-5"})
        missing = _missing(env, REQUIRED_LOGIN_ENV)
        if missing:
            return _json(503, {"error": "cloud backup not configured yet",
                               "env_missing": missing})
        from blomp_backup.google_login import build_auth_url, redirect_uri_for
        url = build_auth_url(env["GOOGLE_CLIENT_ID"].strip(),
                             redirect_uri_for(env["PUBLIC_BASE_URL"].strip()),
                             int(tail),
                             client_secret=env["GOOGLE_CLIENT_SECRET"])
        return 302, "text/html; charset=utf-8", "Google-e jachho...", \
            {"Location": url}

    if path == "/oauth/callback":
        if query.get("error"):
            return _html(400, "Login batil/byartho: "
                              f"{html.escape(str(query['error'][0]))}. "
                              "<a href='/login/google/1'>Abar chesta koro</a>")
        code = (query.get("code") or [""])[0]
        state = (query.get("state") or [""])[0]
        if not code:
            return _html(400, "Code paoa jayni. "
                              "<a href='/login/google/1'>Abar login koro</a>")
        missing = _missing(env, REQUIRED_LOGIN_ENV)
        if missing:
            return _json(503, {"error": "cloud backup not configured yet",
                               "env_missing": missing})
        try:
            from blomp_backup.google_login import (handle_callback,
                                                   redirect_uri_for)
            if http is None:
                import requests as http
            store = store or make_store(env)[0]
            result = handle_callback(
                http, code, state, env["GOOGLE_CLIENT_ID"].strip(),
                env["GOOGLE_CLIENT_SECRET"],
                redirect_uri_for(env["PUBLIC_BASE_URL"].strip()), store)
        except Exception as e:
            return _html(400, "Login sompurno hoyni: "
                              f"{html.escape(str(e)[:200])} "
                              "<a href='/login/google/1'>Abar chesta koro</a>")
        # A connected account may now satisfy the scheduler gate.
        threading.Thread(target=start_scheduler_if_configured,
                         daemon=True).start()
        # ...and the new-mail watcher gate (Telegram mail alerts).
        def _start_mail_watcher():
            try:
                import cloud_telegram
                cloud_telegram.start_mail_watcher_if_configured(env=env)
            except Exception:
                pass
        threading.Thread(target=_start_mail_watcher, daemon=True).start()
        return _html(200,
                     f"<h2>Login hoye geche!</h2>"
                     f"<p>Slot {result['slot']}: "
                     f"<b>{html.escape(result['email'])}</b></p>"
                     f"<p>Porer account-er jonno porer slot-e login koro: "
                     f"<a href='/login/google/{min(result['slot'] + 1, 5)}'>"
                     f"/login/google/{min(result['slot'] + 1, 5)}</a></p>"
                     f"<p><a href='/api/clouds/status'>Status dekho</a></p>")

    return _json(404, {"error": "not found"})


def start_scheduler_if_configured(env=None, store=None):
    """Start backup scheduler thread only when fully configured.
    Returns a small status dict; never raises, never polls Telegram."""
    global _scheduler_started
    env = _env(env)
    with _scheduler_lock:
        if _scheduler_started:
            return {"scheduler": "already-started"}
        missing = _missing(env, REQUIRED_BACKUP_ENV)
        if missing:
            return {"scheduler": "off", "env_missing": missing}
        try:
            store = store or make_store(env)[0]
            connected = [a for a in store.list_accounts()
                         if a.get("refresh_token")]
        except Exception:
            connected = []
        if str(env.get("CLOUD_BACKUP_ENABLED", "")).strip() != "1" \
                and not connected:
            return {"scheduler": "off",
                    "reason": "no Google account connected yet "
                              "(or set CLOUD_BACKUP_ENABLED=1)"}
        try:
            from blomp_backup.config import load_config, GoogleAccount
            from blomp_backup.service import BackupService
            from blomp_backup.scheduler import Scheduler
            config = load_config()
            if connected:  # Neon-stored tokens win over ephemeral file
                config.google = [
                    GoogleAccount(a["slot"], a.get("email", ""),
                                  config.google_client_id,
                                  config.google_client_secret,
                                  a["refresh_token"])
                    for a in connected]
            service = BackupService(config)
            # Telegram notifications for scheduled events (alerts,
            # overflow, daily report) via send-only adapter; it never
            # polls, so the webhook receiver stays sole update owner.
            bot = None
            try:
                import cloud_telegram
                if str(env.get("TG_TOKEN", "")).strip() and \
                        str(env.get("TG_CHAT", "")).strip():
                    bot = cloud_telegram.TelegramNotifyBot(env=env)
                    _orig_run_backup = service.run_backup

                    def _run_backup_notify(*a, **kw):
                        result = _orig_run_backup(*a, **kw)
                        cloud_telegram.notify_owner(
                            cloud_telegram.backup_result_text(result),
                            env=env)
                        return result
                    service.run_backup = _run_backup_notify
            except Exception:
                bot = None
            Scheduler(service, bot=bot, config=config).start_thread()
            _scheduler_started = True
            return {"scheduler": "started",
                    "google_accounts": len(config.google),
                    "blomp_accounts": len(config.blomp)}
        except Exception as e:
            return {"scheduler": "error", "error_type": type(e).__name__}
