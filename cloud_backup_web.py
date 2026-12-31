"""Cloud-backup web integration for the existing muse-ai-backend service.

Google (Gmail + Drive) is the SOURCE to empty, never a destination;
destinations are Blomp/Dropbox/TeraBox (most free space wins). This module
only adds, inside the existing stdlib http.server app:

  GET /api/clouds/status     env present/missing NAMES only, never values
  GET /login/google/<1-5>    302 to Google consent (503 until env is set)
  GET /oauth/callback        code exchange; refresh token stored encrypted
  GET /login/dropbox/<1-3>   302 to Dropbox consent (offline refresh token)
  GET /oauth/dropbox/callback code exchange; refresh token stored encrypted
                               (Neon table cloud_dropbox_tokens)
  GET /connect/terabox/<1-5> owner-only paste page (admin code + cookie)
  POST /connect/terabox/<1-5> cookie tested, then stored Fernet-encrypted
                               (Neon table cloud_terabox_cookies); the
                               cookie never goes through chat and is
                               never logged or echoed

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
import base64, hashlib, hmac, html, json, os, secrets, threading, time
import urllib.parse, urllib.request

REQUIRED_LOGIN_ENV = ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
                      "PUBLIC_BASE_URL", "TOKEN_ENCRYPTION_KEY"]
REQUIRED_BACKUP_ENV = REQUIRED_LOGIN_ENV + ["BLOMP1_EMAIL",
                                            "BLOMP1_ACCESS_KEY",
                                            "BLOMP1_SECRET_KEY"]
OPTIONAL_ENV = ["DATABASE_URL", "OVERFLOW_ENABLED", "CLOUD_BACKUP_ENABLED",
                "DROPBOX_APP_KEY", "DROPBOX_APP_SECRET",
                "DROPBOX1_REFRESH_TOKEN", "TERABOX_ENABLED",
                "TERABOX1_COOKIE"]
# Dropbox destination connect (owner places app key/secret himself in
# Render env; refresh token then comes from the OAuth flow below and is
# stored encrypted in Neon, never in env/chat/logs).
REQUIRED_DROPBOX_ENV = ["DROPBOX_APP_KEY", "DROPBOX_APP_SECRET",
                        "PUBLIC_BASE_URL", "TOKEN_ENCRYPTION_KEY"]
DROPBOX_MAX_SLOTS = 3
TERABOX_MAX_SLOTS = 5
TERABOX_COOKIE_MIN_LEN = 30
TERABOX_COOKIE_MAX_LEN = 8000
TERABOX_POST_MAX_BYTES = 16384
# Abuse guard for the paste endpoint: attempts per (IP, slot) window.
TERABOX_RATE_LIMIT = 5
TERABOX_RATE_WINDOW_SECONDS = 600
_terabox_attempts = {}
_terabox_attempts_lock = threading.Lock()
DROPBOX_AUTH_URL = "https://www.dropbox.com/oauth2/authorize"
DROPBOX_TOKEN_URL = "https://api.dropboxapi.com/oauth2/token"
DROPBOX_ACCOUNT_URL = "https://api.dropboxapi.com/2/users/get_current_account"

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


class NeonDropboxTokenStore(NeonTokenStore):
    """Dropbox refresh tokens, encrypted, separate Neon table."""
    TABLE = "cloud_dropbox_tokens"

    def save_account(self, slot, email, refresh_token, scopes=None):
        slot = int(slot)
        if not 1 <= slot <= DROPBOX_MAX_SLOTS:
            raise ValueError(f"slot must be 1-{DROPBOX_MAX_SLOTS}")
        from blomp_backup.google_login import encrypt_token
        self._ensure()
        data = {"email": email or "",
                "refresh_token_enc": encrypt_token(refresh_token, self.key),
                "scopes": scopes or [],
                "updated_at": int(time.time())}
        self.sql(f"INSERT INTO {self.TABLE} (slot,data) VALUES ($1,$2::jsonb) "
                 "ON CONFLICT (slot) DO UPDATE SET data=$2::jsonb, "
                 "updated_at=now()", [str(slot), json.dumps(data)])
        return {"slot": slot, "email": email or ""}


def make_dropbox_store(env=None, sql=None):
    """Neon store when DATABASE_URL is set, else ephemeral file fallback."""
    env = _env(env)
    key = normalize_encryption_key(env.get("TOKEN_ENCRYPTION_KEY", ""))
    if sql is not None or str(env.get("DATABASE_URL", "")).strip():
        return NeonDropboxTokenStore(
            str(env.get("DATABASE_URL", "")).strip(), key=key, sql=sql), \
            "neon-postgres"
    from blomp_backup.google_login import TokenStore
    return TokenStore(env.get("DROPBOX_TOKENS_FILE", "dropbox_tokens.json"),
                      key=key), "ephemeral-file"


class NeonTeraBoxCookieStore(NeonTokenStore):
    """TeraBox session cookies, Fernet-encrypted, separate Neon table.

    The cookie is a session credential: it is only ever stored
    encrypted, decrypted in-memory when building destinations, and
    never logged or returned by status/page responses."""
    TABLE = "cloud_terabox_cookies"

    def save_cookie(self, slot, cookie):
        slot = int(slot)
        if not 1 <= slot <= TERABOX_MAX_SLOTS:
            raise ValueError(f"slot must be 1-{TERABOX_MAX_SLOTS}")
        from blomp_backup.google_login import encrypt_token
        self._ensure()
        data = {"cookie_enc": encrypt_token(cookie, self.key),
                "updated_at": int(time.time())}
        self.sql(f"INSERT INTO {self.TABLE} (slot,data) VALUES ($1,$2::jsonb) "
                 "ON CONFLICT (slot) DO UPDATE SET data=$2::jsonb, "
                 "updated_at=now()", [str(slot), json.dumps(data)])
        return {"slot": slot}

    def get_cookie(self, slot):
        from blomp_backup.google_login import decrypt_token
        rec = self._rows().get(str(int(slot)))
        if not rec or not rec.get("cookie_enc"):
            return ""
        return decrypt_token(rec["cookie_enc"], self.key)

    def list_accounts(self):
        out = []
        for slot in sorted(self._rows(), key=int):
            if not 1 <= int(slot) <= TERABOX_MAX_SLOTS:
                continue
            try:
                cookie = self.get_cookie(int(slot))
            except Exception:
                cookie = ""
            if cookie:
                out.append({"slot": int(slot), "cookie": cookie})
        return out


def make_terabox_store(env=None, sql=None):
    """Neon store when DATABASE_URL is set (or sql injected for tests).

    No file fallback: a session cookie must not sit in an ephemeral
    plaintext-ish file. Returns (store_or_None, kind)."""
    env = _env(env)
    key = normalize_encryption_key(env.get("TOKEN_ENCRYPTION_KEY", ""))
    if sql is not None or str(env.get("DATABASE_URL", "")).strip():
        return NeonTeraBoxCookieStore(
            str(env.get("DATABASE_URL", "")).strip(), key=key, sql=sql), \
            "neon-postgres"
    return None, "unavailable (DATABASE_URL not set)"


def dropbox_redirect_uri(env):
    return str(env.get("PUBLIC_BASE_URL", "")).strip().rstrip("/") + \
        "/oauth/dropbox/callback"


def _dropbox_state_sign(slot, nonce, secret):
    msg = f"dropbox.{slot}.{nonce}".encode()
    return hmac.new((secret or "blomp-backup").encode(), msg,
                    hashlib.sha256).hexdigest()[:32]


def make_dropbox_state(slot, app_secret):
    nonce = secrets.token_urlsafe(16)
    return f"{int(slot)}.{nonce}.{_dropbox_state_sign(slot, nonce, app_secret)}"


def parse_dropbox_state(state, app_secret):
    try:
        slot_s, nonce, sig = str(state).split(".", 2)
        slot = int(slot_s)
    except (ValueError, AttributeError):
        return None
    if not 1 <= slot <= DROPBOX_MAX_SLOTS:
        return None
    if not hmac.compare_digest(
            sig, _dropbox_state_sign(slot, nonce, app_secret)):
        return None
    return slot


def build_dropbox_auth_url(env, slot):
    params = {
        "client_id": str(env.get("DROPBOX_APP_KEY", "")).strip(),
        "redirect_uri": dropbox_redirect_uri(env),
        "response_type": "code",
        # offline => Dropbox issues a refresh_token we can store
        "token_access_type": "offline",
        "state": make_dropbox_state(slot, env.get("DROPBOX_APP_SECRET", "")),
    }
    return DROPBOX_AUTH_URL + "?" + urllib.parse.urlencode(params)


def exchange_dropbox_code(http, code, env):
    """Code -> token dict. Error messages carry Dropbox's error name
    only, never the code/secret/token values."""
    r = http.post(DROPBOX_TOKEN_URL, data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": dropbox_redirect_uri(env),
        "client_id": str(env.get("DROPBOX_APP_KEY", "")).strip(),
        "client_secret": env.get("DROPBOX_APP_SECRET", ""),
    }, timeout=30)
    data = r.json()
    if r.status_code != 200 or "access_token" not in data:
        raise RuntimeError(
            f"Dropbox code exchange failed ({r.status_code}): "
            f"{data.get('error', 'unknown')}")
    return data


def fetch_dropbox_email(http, access_token):
    """Best-effort account email for the label; '' on any failure."""
    try:
        r = http.post(DROPBOX_ACCOUNT_URL,
                      headers={"Authorization": f"Bearer {access_token}",
                               "Content-Type": "application/json"},
                      json={}, timeout=30)
        if r.status_code == 200:
            return str(r.json().get("email", "") or "")
    except Exception:
        pass
    return ""


def handle_dropbox_callback(http, code, state, env, store):
    slot = parse_dropbox_state(state, env.get("DROPBOX_APP_SECRET", ""))
    if slot is None:
        raise ValueError("invalid state (login link expired or tampered); "
                         "try again")
    tokens = exchange_dropbox_code(http, code, env)
    refresh = tokens.get("refresh_token", "")
    if not refresh:
        raise RuntimeError("Dropbox did not return a refresh_token; "
                           "remove app access in Dropbox and connect again")
    email = fetch_dropbox_email(http, tokens["access_token"])
    store.save_account(slot, email, refresh,
                       scopes=str(tokens.get("scope", "")).split())
    return {"slot": slot, "email": email}


def inject_dropbox_accounts(config, env=None, dropbox_store=None):
    """Add Neon-stored Dropbox accounts to config.dropbox.

    Env refresh tokens win per slot; stored tokens only fill empty
    slots. Fully isolated: any Dropbox/Neon failure leaves config
    unchanged so Google/Blomp/mail watcher keep working.
    Returns number of stored accounts added."""
    env = _env(env)
    try:
        store = dropbox_store or make_dropbox_store(env)[0]
        stored = [a for a in store.list_accounts()
                  if a.get("refresh_token")
                  and 1 <= int(a.get("slot", 0)) <= DROPBOX_MAX_SLOTS]
    except Exception:
        return 0
    if not stored:
        return 0
    try:
        from blomp_backup.config import DropboxAccount
        have = {int(a.index) for a in getattr(config, "dropbox", []) or []
                if str(getattr(a, "refresh_token", "")).strip()}
        added = 0
        for a in stored:
            slot = int(a["slot"])
            if slot in have:
                continue
            app_key = (str(env.get(f"DROPBOX{slot}_APP_KEY", "")).strip()
                       or str(env.get("DROPBOX_APP_KEY", "")).strip())
            app_secret = (env.get(f"DROPBOX{slot}_APP_SECRET", "")
                          or env.get("DROPBOX_APP_SECRET", ""))
            if not app_key or not app_secret:
                continue
            config.dropbox.append(DropboxAccount(
                slot, app_key, app_secret, a["refresh_token"],
                float(env.get(f"DROPBOX{slot}_QUOTA_GB", "2") or 2),
                email=a.get("email", ""),
                folder=env.get(f"DROPBOX{slot}_FOLDER", "/blomp-backup")
                or "/blomp-backup"))
            added += 1
        config.dropbox.sort(key=lambda a: int(a.index))
        return added
    except Exception:
        return 0


def inject_terabox_accounts(config, env=None, terabox_store=None):
    """Add Neon-stored TeraBox cookies to config.terabox.

    Env cookies (TERABOX<i>_COOKIE via load_config) win per slot;
    stored cookies only fill empty slots. A stored cookie also turns
    config.terabox_enabled on, so the owner does not need to set
    TERABOX_ENABLED=1 in Render after using /connect/terabox.
    Fully isolated: any failure leaves config unchanged.
    Returns number of stored accounts added."""
    env = _env(env)
    try:
        store = terabox_store or make_terabox_store(env)[0]
        if store is None:
            return 0
        stored = [a for a in store.list_accounts()
                  if a.get("cookie")
                  and 1 <= int(a.get("slot", 0)) <= TERABOX_MAX_SLOTS]
    except Exception:
        return 0
    if not stored:
        return 0
    try:
        from blomp_backup.config import TeraBoxAccount
        have = {int(a.index) for a in getattr(config, "terabox", []) or []
                if str(getattr(a, "cookie", "")).strip()}
        added = 0
        for a in stored:
            slot = int(a["slot"])
            if slot in have:
                continue
            config.terabox.append(TeraBoxAccount(
                slot, a["cookie"],
                float(env.get(f"TERABOX{slot}_QUOTA_GB", "1024") or 1024),
                email=str(env.get(f"TERABOX{slot}_EMAIL", "")).strip(),
                folder=env.get(f"TERABOX{slot}_FOLDER", "/blomp-backup")
                or "/blomp-backup"))
            added += 1
        config.terabox.sort(key=lambda a: int(a.index))
        config.terabox_enabled = True
        return added
    except Exception:
        return 0


def make_store(env=None):
    """Neon store when DATABASE_URL is set, else ephemeral file fallback."""
    env = _env(env)
    key = normalize_encryption_key(env.get("TOKEN_ENCRYPTION_KEY", ""))
    if str(env.get("DATABASE_URL", "")).strip():
        return NeonTokenStore(env["DATABASE_URL"].strip(), key=key), "neon-postgres"
    from blomp_backup.google_login import TokenStore
    return TokenStore(env.get("GOOGLE_TOKENS_FILE", "tokens.json"),
                      key=key), "ephemeral-file"


def status(env=None, store=None, dropbox_store=None, terabox_store=None):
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
    # Dropbox readiness: names/count only, never values or emails.
    # Only query the token store when Dropbox env is configured (or a
    # store was injected), so plain status stays cheap/offline-safe.
    dropbox_connected = "unknown"
    if dropbox_store is not None or _present(
            env, ["DROPBOX_APP_KEY", "DROPBOX_APP_SECRET"]):
        try:
            dstore = dropbox_store or make_dropbox_store(env)[0]
            if hasattr(dstore, "connected_slots"):
                dropbox_connected = [s for s in dstore.connected_slots()
                                     if 1 <= s <= DROPBOX_MAX_SLOTS]
            else:
                dropbox_connected = [a["slot"] for a in dstore.list_accounts()
                                     if a.get("refresh_token")]
        except Exception:
            dropbox_connected = "unknown"
    dropbox_status = {
        "app_key_present": bool(str(env.get("DROPBOX_APP_KEY", "")).strip()),
        "app_secret_present": bool(
            str(env.get("DROPBOX_APP_SECRET", "")).strip()),
        "env_missing": _missing(env, REQUIRED_DROPBOX_ENV),
        "ready_for_login": not _missing(env, REQUIRED_DROPBOX_ENV),
        "connected_slots": dropbox_connected,
        "connected_count": (len(dropbox_connected)
                            if isinstance(dropbox_connected, list) else None),
        "login_links": [f"/login/dropbox/{i}"
                        for i in range(1, DROPBOX_MAX_SLOTS + 1)],
        "redirect_uri_path": "/oauth/dropbox/callback",
    }
    terabox_cookie_names = _present(
        env, [f"TERABOX{i}_COOKIE" for i in range(1, TERABOX_MAX_SLOTS + 1)])
    # Stored cookies: slots/count only, never values. Query Neon only
    # when a store is injected or DATABASE_URL is configured.
    terabox_stored_slots = []
    if terabox_store is not None or str(
            env.get("DATABASE_URL", "")).strip():
        try:
            tstore = terabox_store or make_terabox_store(env)[0]
            if tstore is not None:
                terabox_stored_slots = [
                    s for s in tstore.connected_slots()
                    if 1 <= s <= TERABOX_MAX_SLOTS]
        except Exception:
            terabox_stored_slots = []
    terabox_env_enabled = str(env.get("TERABOX_ENABLED", "")).strip() == "1"
    terabox_status = {
        "enabled": terabox_env_enabled or bool(terabox_stored_slots),
        "cookie_env_present": terabox_cookie_names,
        "stored_slots": terabox_stored_slots,
        "stored_count": len(terabox_stored_slots),
        "configured": ((terabox_env_enabled
                        and bool(terabox_cookie_names))
                       or bool(terabox_stored_slots)),
        "connect_links": [f"/connect/terabox/{i}"
                          for i in range(1, TERABOX_MAX_SLOTS + 1)],
        "experimental": True,
        "verified": False,
        "note": "Experimental/unverified; source deletion never relies "
                "on a TeraBox-only copy.",
    }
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
        "login_links": [f"/login/google/{i}" for i in range(1, 51)],
        "dropbox": dropbox_status,
        "terabox": terabox_status,
        "note": "Values are never shown. Originals deleted only after "
                "owner approval + verified transfer.",
    }


def _json(code, data):
    return code, "application/json", json.dumps(data), {}


def _html(code, body, headers=None):
    return code, "text/html; charset=utf-8", body, headers or {}


_CONNECT_HEADERS = {"Cache-Control": "no-store",
                    "X-Robots-Tag": "noindex, nofollow",
                    "Referrer-Policy": "no-referrer"}


def terabox_connect_page(slot, error=""):
    """Simple Bengali owner-only paste page. No external assets."""
    err = (f"<p style='color:#b00020'><b>{html.escape(error)}</b></p>"
           if error else "")
    return f"""<!DOCTYPE html>
<html lang="bn"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>TeraBox connect — slot {slot}</title></head>
<body style="font-family:sans-serif;max-width:520px;margin:24px auto;padding:0 16px;line-height:1.6">
<h2>TeraBox connect করো (slot {slot})</h2>
{err}
<p>এখানে cookie paste করলে সেটা <b>সোজা তোমার নিজের server-এ
encrypted (তালাবদ্ধ) হয়ে save হবে</b>। Chat-এ যাবে না, Muse দেখবে না।</p>
<ol>
<li>তোমার admin code দাও</li>
<li><b>সবচেয়ে সহজ উপায়:</b> Cookie Editor-এ <b>Export</b> চাপো,
তারপর <b>Header String</b> বেছে copy করে পুরোটা এখানে paste করো।
দুইটা <code>ndus</code> থাকলেও সমস্যা নাই, page নিজে ঠিকটা
খুঁজে নেবে।</li>
<li>চাইলে <code>ndus</code>-এর <b>শুধু Value-টা</b> paste করলেও
হবে — <code>ndus=</code> লিখতে হবে না। তখন <b>Domain
<code>.terabox.com</code></b> লেখাটা নেবে, <b>Host Only</b> লেখা
<code>dm.terabox.com</code>-এরটা না, আর
<code>ndut_fmt</code>/<code>ndut_fmv</code>-ও না।</li>
<li>Connect চাপো</li>
</ol>
<form method="post" action="/connect/terabox/{slot}" autocomplete="off">
<p><label>Admin code<br>
<input type="password" name="admin_code" autocomplete="off"
 style="width:100%;padding:10px;font-size:16px"></label></p>
<p><label>TeraBox cookie<br>
<input type="password" name="cookie" autocomplete="off" spellcheck="false"
 style="width:100%;padding:10px;font-size:16px"></label></p>
<p><button type="submit" style="padding:12px 28px;font-size:17px">
Connect করো</button></p>
</form>
<p>Cookie কাউকে পাঠিও না, chat-এও না। শুধু এই page-এই paste করো।</p>
</body></html>"""


def _terabox_rate_limited(client_ip, slot):
    """True when this (IP, slot) used up its attempts in the window.
    Records the attempt otherwise. In-memory only."""
    key = (str(client_ip or "global"), int(slot))
    now = time.time()
    with _terabox_attempts_lock:
        recent = [t for t in _terabox_attempts.get(key, [])
                  if now - t < TERABOX_RATE_WINDOW_SECONDS]
        if len(recent) >= TERABOX_RATE_LIMIT:
            _terabox_attempts[key] = recent
            return True
        recent.append(now)
        _terabox_attempts[key] = recent
        return False


def _reset_terabox_rate_limit():
    with _terabox_attempts_lock:
        _terabox_attempts.clear()


_COOKIE_NAME_RE = None  # compiled lazily (re is not a top-level import)
_NDUS_MIN_LEN = 16


def _clean_cookie_value(value):
    """Strip spaces/quotes a paste commonly adds around a value."""
    value = str(value or "").strip()
    while len(value) >= 2 and value[0] == value[-1] and \
            value[0] in "\"'":
        value = value[1:-1].strip()
    return value.replace(" ", "").replace("\t", "")


def validate_terabox_cookie(cookie):
    """Forgiving format check; returns a normalized cookie header.

    Accepts a bare ndus value, ``ndus=value``, ``ndus= value``, a
    quoted value, ``ndus: value``, and a full Cookie header string
    (e.g. Cookie-Editor Export -> Header String: ndus plus
    csrfToken/browserid/lang/ndut_fmt/jstoken2/... — the extra
    cookies are preserved). ALL distinct ndus values are kept, in
    paste order: an export can carry two (the .terabox.com one and
    a Host Only dm one) and test_terabox_cookie tries each. Raises
    ValueError with a plain Bengali message that never echoes input.
    """
    global _COOKIE_NAME_RE
    if _COOKIE_NAME_RE is None:
        import re
        _COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
    cookie = str(cookie or "").strip()
    if cookie.lower().startswith("cookie:"):
        cookie = cookie[len("cookie:"):].strip()
    if not cookie:
        raise ValueError("Cookie দাওনি। Cookie Editor-এ Export -> "
                         "Header String copy করে paste করো, নয়তো "
                         "ndus-এর Value-টা paste করো।")
    if any(ord(c) < 32 for c in cookie):
        raise ValueError("Cookie-টা ঠিকমতো paste হয়নি। "
                         "এক লাইনে পুরোটা paste করো।")
    if len(cookie) > TERABOX_COOKIE_MAX_LEN:
        raise ValueError("Cookie-টা খুব বড়। Cookie Editor-এ Export "
                         "-> Header String-টা, নয়তো শুধু ndus-এর "
                         "Value-টা paste করো।")

    pairs, seen, ndus_values = [], set(), []
    for part in cookie.split(";"):
        part = part.strip().rstrip(",")
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if not _COOKIE_NAME_RE.match(name) or name == "__tb_base":
            continue  # pseudo-cookie is ours to set, never trust input
        value = _clean_cookie_value(value)
        if name == "ndus":
            if value and value not in ndus_values:
                ndus_values.append(value)
                pairs.append((name, value))
            continue
        if name in seen:
            continue
        seen.add(name)
        pairs.append((name, value))

    ndus = next((v for v in ndus_values if len(v) >= _NDUS_MIN_LEN), "")
    if not ndus_values and len(pairs) == 1 and \
            (len(pairs[0][0]) > 32 or not pairs[0][1]):
        pairs = []  # a bare value whose padding "=" looked like a pair
    if not ndus_values and not pairs:
        # Bare value (optionally quoted, or "ndus: value" / "ndus value").
        bare = cookie
        lowered = bare.lower()
        if lowered.startswith("ndus") and len(bare) > 4 and \
                bare[4] in ":= \t":
            bare = bare[4:].lstrip(":= \t")
        ndus = _clean_cookie_value(bare)
        if ndus and all(c.isalnum() or c in "._~%+/=-" for c in ndus):
            pairs = [("ndus", ndus)]
        else:
            ndus = ""
    if len(ndus) < _NDUS_MIN_LEN:
        raise ValueError("ndus-এর Value-টা পেলাম না। Cookie Editor-এ "
                         "Export -> Header String copy করে পুরোটা "
                         "paste করো, নয়তো Domain .terabox.com লেখা "
                         "ndus-এর Value-টা পুরোটা copy করে paste করো।")
    return "; ".join(f"{name}={value}" for name, value in pairs
                     if value)


TERABOX_DEFAULT_TOTAL_BYTES = 1024 * 1024 ** 3


def test_terabox_cookie_full(cookie, http=None):
    """Strict live session check; returns (used, total, winning_cookie).

    Tries every distinct ndus candidate in the pasted header (an
    export can carry the .terabox.com ndus and a Host Only dm one),
    each combined with the other pasted cookies, on www first and
    then dm (his login may live there). Per combination: (1)
    /api/quota with total > 0; (2) /api/list of the root folder
    with errno 0 as session proof, reporting the default 1024 GB
    total. Each call tries scraped jsToken, then a jstoken/jstoken2
    cookie if pasted, then no token (TeraBoxStorage._get_json).
    Strict errno==0 proof throughout — an invalid session stores
    nothing. The winning cookie is normalized to a single ndus
    plus the other cookies, with __tb_base=dm appended when the
    dm host won so later backup calls use that base. Raises
    TeraBoxError with a secret-free diagnostic code on any doubt.
    Deliberately NOT TeraBoxStorage._usage (its folder-sum fallback
    could pass an invalid session)."""
    from blomp_backup.config import TeraBoxAccount
    from blomp_backup.terabox_storage import (
        TeraBoxError, TeraBoxStorage, build_cookie_header,
        ndus_candidates, parse_cookie_pairs, with_base_cookie)
    if http is None:
        import requests as http
    candidates = ndus_candidates(cookie)
    others = [(n, v) for n, v in parse_cookie_pairs(cookie)
              if n != "ndus"]
    if not candidates:
        raise TeraBoxError("TeraBox session check failed",
                           step="quota/list", host="www+dm", errno=-6)
    steps, hosts_tried = [], []
    last_errno, last_http = None, None
    for host in ("www", "dm"):
        hosts_tried.append(host)
        for ndus in candidates:
            combo = build_cookie_header(ndus, others)
            storage = TeraBoxStorage(TeraBoxAccount(1, combo),
                                     http=http, base=host)
            try:
                data = storage._get_json("/api/quota", checkfree="1")
                total = int(data.get("total", 0) or 0)
                used = int(data.get("used", 0) or 0)
                if total > 0:
                    return used, total, with_base_cookie(combo, host)
                steps.append("quota")
                last_errno = 0
            except Exception as e:
                steps.append(getattr(e, "step", "quota"))
                if getattr(e, "errno", None) is not None:
                    last_errno = e.errno
                if getattr(e, "http_status", None) is not None:
                    last_http = e.http_status
            try:
                storage._get_json("/api/list", dir="/", order="time",
                                  desc="1", num="100", page="1")
                return (0, TERABOX_DEFAULT_TOTAL_BYTES,
                        with_base_cookie(combo, host))
            except Exception as e:
                steps.append(getattr(e, "step", "list"))
                if getattr(e, "errno", None) is not None:
                    last_errno = e.errno
                if getattr(e, "http_status", None) is not None:
                    last_http = e.http_status
    raise TeraBoxError("TeraBox session check failed",
                       step="/".join(dict.fromkeys(steps)),
                       host="+".join(hosts_tried),
                       errno=last_errno, http_status=last_http)


def test_terabox_cookie(cookie, http=None):
    """(used, total) wrapper over test_terabox_cookie_full."""
    used, total, _winning = test_terabox_cookie_full(cookie, http=http)
    return used, total

def handle_post(path, body=b"", env=None, terabox_store=None, http=None,
                client_ip=None):
    """POST /connect/terabox/<1-5>. Returns (code, ctype, body, headers).
    Admin code + cookie are never logged or echoed."""
    env = _env(env)
    if not path.startswith("/connect/terabox/"):
        return _json(404, {"error": "not found"})
    tail = path.rsplit("/", 1)[-1]
    if not tail.isdigit() or not 1 <= int(tail) <= TERABOX_MAX_SLOTS:
        return _json(400, {"error": f"slot must be 1-{TERABOX_MAX_SLOTS}"})
    slot = int(tail)
    if isinstance(body, str):
        body = body.encode()
    if len(body or b"") > TERABOX_POST_MAX_BYTES:
        return _html(413, terabox_connect_page(
            slot, "পাঠানো তথ্য খুব বড়। আবার চেষ্টা করো।"),
            _CONNECT_HEADERS)
    if _terabox_rate_limited(client_ip, slot):
        return _html(429, terabox_connect_page(
            slot, "অনেকবার চেষ্টা হয়েছে। ১০ মিনিট পরে আবার চেষ্টা করো।"),
            _CONNECT_HEADERS)
    form = urllib.parse.parse_qs((body or b"").decode("utf-8", "replace"))
    admin_code = (form.get("admin_code") or [""])[0]
    cookie = (form.get("cookie") or [""])[0]
    expected = str(env.get("INCOME_ADMIN_TOKEN", "")).strip()
    if not expected:
        return _html(503, terabox_connect_page(
            slot, "Server-এ admin code বসানো নেই, তাই এখন connect "
                  "করা যাবে না।"), _CONNECT_HEADERS)
    if not hmac.compare_digest(str(admin_code).encode(),
                               expected.encode()):
        return _html(403, terabox_connect_page(
            slot, "Admin code ভুল। ঠিক code দিয়ে আবার চেষ্টা করো।"),
            _CONNECT_HEADERS)
    if not str(env.get("TOKEN_ENCRYPTION_KEY", "")).strip():
        return _html(503, terabox_connect_page(
            slot, "Server-এ encryption key বসানো নেই, তাই এখন "
                  "connect করা যাবে না।"), _CONNECT_HEADERS)
    try:
        import cryptography  # noqa: F401
    except Exception:
        # Never store a session cookie with the b64 fallback.
        return _html(503, terabox_connect_page(
            slot, "Server-এ encryption চালু নেই, তাই এখন connect "
                  "করা যাবে না।"), _CONNECT_HEADERS)
    store = terabox_store or make_terabox_store(env)[0]
    if store is None:
        return _html(503, terabox_connect_page(
            slot, "Server-এ database বসানো নেই, তাই এখন connect "
                  "করা যাবে না।"), _CONNECT_HEADERS)
    try:
        cookie = validate_terabox_cookie(cookie)
    except ValueError as e:
        return _html(400, terabox_connect_page(
            slot, f"{e} [step: format]"), _CONNECT_HEADERS)
    try:
        used, total, cookie = test_terabox_cookie_full(
            cookie, http=http)
    except Exception as e:
        # Secret-free diagnostic code (step/errno/http only) so a
        # screenshot of this page is enough to diagnose the failure.
        diag = str(getattr(e, "diag", "") or "")
        if not diag.startswith("[step: ") or len(diag) > 80 or \
                any(c not in "[]abcdefghijklmnopqrstuvwxyz0123456789"
                             ":/,.+- " for c in diag):
            diag = "[step: session]"
        return _html(400, terabox_connect_page(
            slot, "TeraBox cookie-টা কাজ করলো না — হয়তো login "
                  "শেষ হয়ে গেছে। TeraBox-এ আবার login করে Cookie "
                  "Editor-এ Export -> Header String copy করে পুরোটা "
                  "paste করো। "
                  f"কিছুই save হয়নি। {diag}"),
            _CONNECT_HEADERS)
    try:
        store.save_cookie(slot, cookie)
    except Exception:
        return _html(500, terabox_connect_page(
            slot, "Save করতে সমস্যা হলো। একটু পরে আবার চেষ্টা করো।"),
            _CONNECT_HEADERS)
    # A stored cookie may now satisfy the scheduler gate.
    threading.Thread(target=start_scheduler_if_configured,
                     daemon=True).start()
    gb = 1024 ** 3
    return _html(200,
                 "<h2>TeraBox connect হয়ে গেছে! ✅</h2>"
                 f"<p>Slot {slot} — জায়গা: {used / gb:.1f} GB / "
                 f"{total / gb:.0f} GB ব্যবহার হয়েছে।</p>"
                 "<p>Cookie encrypted হয়ে server-এ save হয়েছে। "
                 "Telegram-এ /clouds দিলে TeraBox destination "
                 "দেখা যাবে।</p>"
                 "<p><a href='/api/clouds/status'>Status দেখো</a></p>",
                 _CONNECT_HEADERS)


def handle_get(path, query=None, env=None, store=None, http=None,
               dropbox_store=None, terabox_store=None):
    """Return (code, content_type, body, headers). Never raises for
    expected states (missing env, bad slot, Google error)."""
    env = _env(env)
    query = query or {}
    if path == "/api/clouds/status":
        return _json(200, status(env=env, store=store,
                                 dropbox_store=dropbox_store,
                                 terabox_store=terabox_store))

    if path.startswith("/connect/terabox/"):
        tail = path.rsplit("/", 1)[-1]
        if not tail.isdigit() or not 1 <= int(tail) <= TERABOX_MAX_SLOTS:
            return _json(400,
                         {"error": f"slot must be 1-{TERABOX_MAX_SLOTS}"})
        return _html(200, terabox_connect_page(int(tail)),
                     _CONNECT_HEADERS)

    if path.startswith("/login/google/"):
        tail = path.rsplit("/", 1)[-1]
        if not tail.isdigit() or not 1 <= int(tail) <= 50:
            return _json(400, {"error": "slot must be 1-50"})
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
                     f"<a href='/login/google/{min(result['slot'] + 1, 20)}'>"
                     f"/login/google/{min(result['slot'] + 1, 20)}</a></p>"
                     f"<p><a href='/api/clouds/status'>Status dekho</a></p>")

    if path == "/login/dropbox" or path.startswith("/login/dropbox/"):
        tail = path.rsplit("/", 1)[-1]
        slot = 1 if path == "/login/dropbox" else (
            int(tail) if tail.isdigit() else 0)
        if not 1 <= slot <= DROPBOX_MAX_SLOTS:
            return _json(400, {"error": f"slot must be 1-{DROPBOX_MAX_SLOTS}"})
        missing = _missing(env, REQUIRED_DROPBOX_ENV)
        if missing:
            return _json(503, {"error": "Dropbox connect not configured yet",
                               "env_missing": missing})
        return 302, "text/html; charset=utf-8", "Dropbox-e jachho...", \
            {"Location": build_dropbox_auth_url(env, slot)}

    if path == "/oauth/dropbox/callback":
        if query.get("error"):
            return _html(400, "Dropbox connect batil/byartho: "
                              f"{html.escape(str(query['error'][0]))}. "
                              "<a href='/login/dropbox/1'>Abar chesta koro</a>")
        code = (query.get("code") or [""])[0]
        state = (query.get("state") or [""])[0]
        if not code:
            return _html(400, "Code paoa jayni. "
                              "<a href='/login/dropbox/1'>Abar connect koro</a>")
        missing = _missing(env, REQUIRED_DROPBOX_ENV)
        if missing:
            return _json(503, {"error": "Dropbox connect not configured yet",
                               "env_missing": missing})
        try:
            if http is None:
                import requests as http
            dstore = dropbox_store or make_dropbox_store(env)[0]
            result = handle_dropbox_callback(http, code, state, env, dstore)
        except Exception as e:
            return _html(400, "Dropbox connect sompurno hoyni: "
                              f"{html.escape(str(e)[:200])} "
                              "<a href='/login/dropbox/1'>Abar chesta koro</a>")
        nxt = min(result["slot"] + 1, DROPBOX_MAX_SLOTS)
        return _html(200,
                     "<h2>Dropbox connect hoye geche!</h2>"
                     f"<p>Slot {result['slot']}"
                     + (f": <b>{html.escape(result['email'])}</b>"
                        if result["email"] else "")
                     + "</p><p>Telegram-e /clouds dile Dropbox destination "
                       "dekha jabe.</p>"
                     f"<p>Porer Dropbox account-er jonno: "
                     f"<a href='/login/dropbox/{nxt}'>/login/dropbox/{nxt}</a></p>"
                     "<p><a href='/api/clouds/status'>Status dekho</a></p>")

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
            inject_dropbox_accounts(config, env)
            inject_terabox_accounts(config, env)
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
                        # same interrupted-marker + progress as /backup
                        cloud_telegram._backup_marker_set(env=env)
                        try:
                            kw.setdefault(
                                "progress",
                                cloud_telegram._progress_notify(env, None))
                            result = _orig_run_backup(*a, **kw)
                        except Exception:
                            cloud_telegram._backup_marker_clear(env=env)
                            raise
                        cloud_telegram.notify_owner(
                            cloud_telegram.backup_result_text(
                                result,
                                base=cloud_telegram._public_base(env)),
                            env=env)
                        cloud_telegram._backup_marker_clear(env=env)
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
