"""Multiple Google account login: one login link per slot (1-5).

Stphan logs in to each Google account himself in the browser; this module
only builds the Google consent link, exchanges the returned code, and stores
the refresh token encrypted at rest. One OAuth client (GOOGLE_CLIENT_ID /
GOOGLE_CLIENT_SECRET, created once by the owner) serves all 5 slots, and one
login covers Gmail + Drive via scopes, so no Gmail app password is needed
for accounts connected this way.

Routes (stdlib http.server, no Flask):
  GET /                    Bengali index with login links for slots 1-5
  GET /login/google/<slot> 302 -> Google consent (access_type=offline,
                           prompt=consent, so a refresh_token is issued)
  GET /oauth/callback      code exchange + userinfo email -> token store
  GET /accounts            connected accounts (email/slot/usage), no tokens

Token store: tokens.json, mode 0600. Refresh tokens are Fernet-encrypted
when `cryptography` is available (it is in requirements.txt) using
TOKEN_ENCRYPTION_KEY; if that env var is missing a key is generated once
and appended to the .env file (0600). If cryptography is somehow missing,
tokens fall back to base64 in the 0600 file -- that is NOT encryption and
is noted in README; install requirements to get Fernet.
Secrets are never displayed in HTML or logs.
"""
import base64, hashlib, hmac, html, json, os, secrets, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode, urlparse, parse_qs

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
DRIVE_ABOUT_URL = "https://www.googleapis.com/drive/v3/about"
MAX_SLOTS = 50

SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    # full Drive: list/download, and delete Google originals only after
    # the owner's cleanup approval gate in service.py
    "https://www.googleapis.com/auth/drive",
    # one login covers Gmail backup too (API instead of app password);
    # modify is needed for approved cleanup of originals
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.modify",
    # full mail scope: permanent delete of transferred originals in
    # owner-approved transfer mode (gmail.modify only allows trash).
    # Existing tokens keep their old scope until the slot re-logins;
    # transfer mode falls back to trash for those.
    "https://mail.google.com/",
]


# --------------------------------------------------------------------------
# encryption helpers
# --------------------------------------------------------------------------
def _fernet(key):
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        return None
    return Fernet(key.encode() if isinstance(key, str) else key)


def generate_encryption_key():
    try:
        from cryptography.fernet import Fernet
        return Fernet.generate_key().decode()
    except ImportError:
        return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def ensure_encryption_key(env_file=".env"):
    """Return TOKEN_ENCRYPTION_KEY, generating + persisting it once if absent."""
    key = os.getenv("TOKEN_ENCRYPTION_KEY", "").strip()
    if key:
        return key
    key = generate_encryption_key()
    os.environ["TOKEN_ENCRYPTION_KEY"] = key
    try:
        fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(f"\nTOKEN_ENCRYPTION_KEY={key}\n")
        os.chmod(env_file, 0o600)
    except OSError:
        pass  # env-only deployment (Render): owner must set it in dashboard
    return key


def encrypt_token(plaintext, key):
    f = _fernet(key)
    if f is not None:
        return "fernet:" + f.encrypt(plaintext.encode()).decode()
    # fallback only when cryptography is missing: obfuscation, NOT encryption
    return "b64:" + base64.b64encode(plaintext.encode()).decode()


def decrypt_token(stored, key):
    if stored.startswith("fernet:"):
        f = _fernet(key)
        if f is None:
            raise RuntimeError("cryptography not installed; cannot decrypt token store")
        return f.decrypt(stored[len("fernet:"):].encode()).decode()
    if stored.startswith("b64:"):
        return base64.b64decode(stored[len("b64:"):]).decode()
    return stored  # tolerate plaintext from older/manual entries


# --------------------------------------------------------------------------
# token store (tokens.json, 0600, encrypted refresh tokens)
# --------------------------------------------------------------------------
class TokenStore:
    def __init__(self, path=None, key=None, env_file=".env"):
        self.path = path or os.getenv("GOOGLE_TOKENS_FILE", "tokens.json")
        self.key = key or ensure_encryption_key(env_file)

    def _load(self):
        if not os.path.exists(self.path):
            return {"version": 1, "accounts": {}}
        with open(self.path, encoding="utf-8") as f:
            data = json.load(f)
        data.setdefault("accounts", {})
        return data

    def _save(self, data):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.chmod(self.path, 0o600)

    def save_account(self, slot, email, refresh_token, scopes=None):
        slot = int(slot)
        if not 1 <= slot <= MAX_SLOTS:
            raise ValueError(f"slot must be 1-{MAX_SLOTS}")
        data = self._load()
        data["accounts"][str(slot)] = {
            "email": email,
            "refresh_token_enc": encrypt_token(refresh_token, self.key),
            "scopes": scopes or SCOPES,
            "updated_at": int(time.time()),
        }
        self._save(data)
        return {"slot": slot, "email": email}

    def get_account(self, slot):
        rec = self._load()["accounts"].get(str(int(slot)))
        if not rec:
            return None
        return {"slot": int(slot), "email": rec.get("email", ""),
                "refresh_token": decrypt_token(rec["refresh_token_enc"], self.key),
                "scopes": rec.get("scopes", []), "updated_at": rec.get("updated_at")}

    def list_accounts(self):
        """Connected accounts with decrypted tokens (internal use only)."""
        out = []
        for slot in sorted(self._load()["accounts"], key=int):
            try:
                out.append(self.get_account(int(slot)))
            except Exception:
                rec = self._load()["accounts"][slot]
                out.append({"slot": int(slot), "email": rec.get("email", ""),
                            "refresh_token": "", "error": "decrypt failed"})
        return out

    def remove_account(self, slot):
        data = self._load()
        data["accounts"].pop(str(int(slot)), None)
        self._save(data)


# --------------------------------------------------------------------------
# OAuth2 authorization-code flow (requests + stdlib only)
# --------------------------------------------------------------------------
def _state_sign(slot, nonce, secret):
    msg = f"{slot}.{nonce}".encode()
    return hmac.new((secret or "blomp-backup").encode(), msg,
                    hashlib.sha256).hexdigest()[:32]


def make_state(slot, client_secret):
    nonce = secrets.token_urlsafe(16)
    return f"{int(slot)}.{nonce}.{_state_sign(slot, nonce, client_secret)}"


def parse_state(state, client_secret):
    """Return slot int if the state signature is valid, else None."""
    try:
        slot_s, nonce, sig = state.split(".", 2)
        slot = int(slot_s)
    except (ValueError, AttributeError):
        return None
    if not 1 <= slot <= MAX_SLOTS:
        return None
    if not hmac.compare_digest(sig, _state_sign(slot, nonce, client_secret)):
        return None
    return slot


def redirect_uri_for(public_base_url):
    return public_base_url.rstrip("/") + "/oauth/callback"


def build_auth_url(client_id, redirect_uri, slot, client_secret="", state=None):
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(SCOPES),
        "access_type": "offline",   # get a refresh_token
        "prompt": "consent",        # force refresh_token on every login
        "include_granted_scopes": "true",
        "state": state or make_state(slot, client_secret),
    }
    return AUTH_URL + "?" + urlencode(params)


def exchange_code(http, code, client_id, client_secret, redirect_uri):
    r = http.post(TOKEN_URL, data={
        "grant_type": "authorization_code",
        "code": code,
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
    }, timeout=30)
    data = r.json()
    if r.status_code != 200 or "access_token" not in data:
        from .google_errors import google_http_error
        raise google_http_error("Google code exchange", r)
    return data  # access_token, refresh_token (with offline+consent), scope...


def fetch_userinfo(http, access_token):
    r = http.get(USERINFO_URL,
                 headers={"Authorization": f"Bearer {access_token}"}, timeout=30)
    if r.status_code != 200:
        from .google_errors import google_http_error
        raise google_http_error("Google userinfo", r)
    return r.json()


def refresh_access_token(http, client_id, client_secret, refresh_token,
                         slot=None):
    r = http.post(TOKEN_URL, data={
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
        "client_secret": client_secret,
    }, timeout=30)
    data = r.json()
    if r.status_code != 200 or "access_token" not in data:
        from .google_errors import google_http_error
        raise google_http_error("Google token refresh", r)
    # scope NAMES only (never the token): diagnoses 403
    # insufficientPermissions from logs
    from .google_errors import log_granted_scopes
    log_granted_scopes(slot, data.get("scope"))
    return data["access_token"]


def fetch_storage_usage(http, client_id, client_secret, refresh_token):
    """(used_bytes, limit_bytes) via Drive about, or None if token fails."""
    try:
        token = refresh_access_token(http, client_id, client_secret, refresh_token)
        r = http.get(DRIVE_ABOUT_URL, headers={"Authorization": f"Bearer {token}"},
                     params={"fields": "storageQuota"}, timeout=30)
        if r.status_code != 200:
            return None
        q = r.json().get("storageQuota", {})
        return int(q.get("usage", 0)), int(q.get("limit", 0) or 0)
    except Exception:
        return None


def handle_callback(http, code, state, client_id, client_secret,
                    redirect_uri, store):
    """Exchange code, fetch email, save encrypted refresh token. Returns
    {slot, email}. Raises ValueError/RuntimeError on bad state/no token."""
    slot = parse_state(state, client_secret)
    if slot is None:
        raise ValueError("invalid state (login link expired or tampered); try again")
    tokens = exchange_code(http, code, client_id, client_secret, redirect_uri)
    refresh = tokens.get("refresh_token", "")
    if not refresh:
        # happens if consent was not re-granted; prompt=consent prevents it
        raise RuntimeError("Google did not return a refresh_token; "
                           "remove app access in Google Account and log in again")
    info = fetch_userinfo(http, tokens["access_token"])
    email = info.get("email", "")
    store.save_account(slot, email, refresh,
                       scopes=(tokens.get("scope") or " ".join(SCOPES)).split())
    return {"slot": slot, "email": email}


# --------------------------------------------------------------------------
# login web server (stdlib http.server)
# --------------------------------------------------------------------------
def _human(n):
    for u in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


def accounts_html(store, client_id="", client_secret="", http=None,
                  usage_fetcher=None):
    """Simple Bengali account list. Never includes tokens."""
    connected = {a["slot"]: a for a in store.list_accounts()}
    rows = []
    for slot in range(1, MAX_SLOTS + 1):
        acc = connected.get(slot)
        if acc:
            usage = ""
            fetcher = usage_fetcher
            if fetcher is None and http is not None and acc.get("refresh_token"):
                fetcher = lambda a: fetch_storage_usage(
                    http, client_id, client_secret, a["refresh_token"])
            if fetcher:
                u = fetcher(acc)
                if u:
                    used, limit = u
                    pct = f" ({100 * used / limit:.1f}%)" if limit else ""
                    usage = f"{_human(used)} / {_human(limit)}{pct}" if limit \
                        else _human(used)
            rows.append(
                f"<tr><td>{slot}</td><td>✅ {html.escape(acc['email'])}</td>"
                f"<td>{html.escape(usage) or '—'}</td>"
                f"<td><a href='/login/google/{slot}'>আবার login</a></td></tr>")
        else:
            rows.append(
                f"<tr><td>{slot}</td><td>❌ login করা হয়নি</td><td>—</td>"
                f"<td><a href='/login/google/{slot}'>Google login করো</a></td></tr>")
    return ("<!doctype html><html lang='bn'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Google Account গুলো</title></head><body>"
            "<h2>📧 Google Account গুলো (multiple login)</h2>"
            "<p>প্রতিটা slot-এ একটা করে Google account login করো। "
            "একবার login করলেই Gmail + Drive দুটোই backup-এর জন্য ready।</p>"
            "<table border='1' cellpadding='8' cellspacing='0'>"
            "<tr><th>Slot</th><th>Account</th><th>Storage ব্যবহার</th><th>Login</th></tr>"
            + "".join(rows) +
            "</table><p>Token এখানে দেখানো হয় না, encrypted file-এ থাকে।</p>"
            "</body></html>")


def make_handler(client_id, client_secret, public_base_url, store, http=None):
    http = http or requests
    redirect_uri = redirect_uri_for(public_base_url)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # never log URLs (callback carries the auth code)

        def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path == "/" or path == "/accounts":
                self._send(200, accounts_html(store, client_id, client_secret,
                                              http=http))
            elif path.startswith("/login/google/"):
                tail = path.rsplit("/", 1)[-1]
                if not tail.isdigit() or not 1 <= int(tail) <= MAX_SLOTS:
                    self._send(400, f"Slot 1-{MAX_SLOTS} এর মধ্যে হতে হবে।")
                    return
                if not client_id:
                    self._send(500, "GOOGLE_CLIENT_ID set করা হয়নি। "
                                    "README-র ধাপ অনুযায়ী আগে OAuth client বানাও।")
                    return
                url = build_auth_url(client_id, redirect_uri, int(tail),
                                     client_secret=client_secret)
                self._send(302, "Google-এ যাচ্ছো…", headers={"Location": url})
            elif path == "/oauth/callback":
                q = parse_qs(parsed.query)
                if q.get("error"):
                    self._send(400, f"Login বাতিল/ব্যর্থ: {html.escape(q['error'][0])}. "
                                    "<a href='/accounts'>আবার চেষ্টা করো</a>")
                    return
                code = (q.get("code") or [""])[0]
                state = (q.get("state") or [""])[0]
                if not code:
                    self._send(400, "Code পাওয়া যায়নি। <a href='/accounts'>আবার login করো</a>")
                    return
                try:
                    result = handle_callback(http, code, state, client_id,
                                             client_secret, redirect_uri, store)
                except Exception as e:
                    self._send(400, f"Login সম্পূর্ণ হয়নি: {html.escape(str(e))} "
                                    "<a href='/accounts'>আবার চেষ্টা করো</a>")
                    return
                self._send(200,
                           f"<h2>✅ Login হয়ে গেছে!</h2>"
                           f"<p>Slot {result['slot']}: "
                           f"<b>{html.escape(result['email'])}</b></p>"
                           f"<p>এবার অন্য account-এর জন্য পরের slot-এ login করো।</p>"
                           f"<p><a href='/accounts'>সব account দেখো</a></p>")
            elif path == "/health":
                self._send(200, "ok", ctype="text/plain")
            else:
                self._send(404, "পাওয়া যায়নি। <a href='/accounts'>Account list</a>")

    return Handler


def run_login_server(host="0.0.0.0", port=None, client_id=None,
                     client_secret=None, public_base_url=None, store=None,
                     http=None):
    """Blocking login server. On Render, PORT env is provided."""
    port = int(port or os.getenv("PORT", "8080"))
    client_id = client_id if client_id is not None else os.getenv("GOOGLE_CLIENT_ID", "")
    client_secret = client_secret if client_secret is not None \
        else os.getenv("GOOGLE_CLIENT_SECRET", "")
    public_base_url = public_base_url or os.getenv(
        "PUBLIC_BASE_URL", f"http://localhost:{port}")
    store = store or TokenStore()
    server = ThreadingHTTPServer(
        (host, port),
        make_handler(client_id, client_secret, public_base_url, store, http=http))
    print(f"Google login server: {public_base_url}/accounts "
          f"(login links /login/google/1 .. /login/google/{MAX_SLOTS})")
    server.serve_forever()
    return server
