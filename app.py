"""MUSE AI COMPANY backend (starter) - stdlib only, fits Render free tier.
No secrets, no real-money payments. Sandbox/catalog API only."""
import json, os, secrets, threading, time, urllib.request, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone, timedelta
try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo(os.environ.get("TZ", "America/New_York"))
except Exception:
    TZ = timezone(timedelta(hours=-5), "EST")
START = time.time()
try:
    import income_cloud
except Exception:  # income module must never break shop/orders
    income_cloud = None
try:
    import telegram_webhook
except Exception:  # webhook must never break shop/orders
    telegram_webhook = None
try:
    import cloud_backup_web
except Exception:  # cloud backup must never break shop/orders/income
    cloud_backup_web = None

PRODUCTS = [
    {"id": "fb-page-setup", "name": "Facebook Page Setup + Optimization", "desc": "Professional page setup, cover, about, CTA button, basic SEO.", "price_usd": 15, "price_stars": 750, "type": "service"},
    {"id": "social-media-monthly", "name": "Social Media Management (Monthly)", "desc": "Content plan, posts, captions and page management for one month.", "price_usd": 99, "price_stars": 4950, "type": "service"},
    {"id": "ad-campaign", "name": "Facebook Ads Campaign Setup", "desc": "Campaign structure, audience targeting and ad copy. Ad budget not included.", "price_usd": 30, "price_stars": 1500, "type": "service"},
    {"id": "intro-video", "name": "Business Intro Video (Vertical)", "desc": "Short vertical intro video for your page, with voiceover and captions.", "price_usd": 10, "price_stars": 500, "type": "digital"},
    {"id": "logo-branding", "name": "Logo + Brand Kit", "desc": "Logo, cover photo and brand colors for your business page.", "price_usd": 20, "price_stars": 1000, "type": "digital"},
    {"id": "content-pack-30", "name": "30-Day Content Pack", "desc": "30 post ideas with captions and hashtags for your niche.", "price_usd": 25, "price_stars": 1250, "type": "digital"},
    {"id": "telegram-shop-setup", "name": "Telegram Shop Setup", "desc": "Your own Telegram bot shop with Stars + crypto payment setup.", "price_usd": 50, "price_stars": 2500, "type": "service"},
    {"id": "marketing-consultation", "name": "Digital Marketing Consultation (1 hour)", "desc": "One-to-one session: page audit, growth plan and ad strategy.", "price_usd": 20, "price_stars": 1000, "type": "service"},
]
ORDERS = {}
LOCK = threading.Lock()


# --- Permanent order storage: Neon Postgres over its HTTP SQL API (stdlib only).
# DATABASE_URL comes from the host environment; never hardcode it.
DATABASE_URL = os.environ.get("DATABASE_URL", "")
_db_ready = False

def _neon_sql(query, params=None):
    host = urllib.parse.urlparse(DATABASE_URL).hostname
    req = urllib.request.Request(
        f"https://{host}/sql",
        data=json.dumps({"query": query, "params": params or []}).encode(),
        headers={"Content-Type": "application/json",
                 "Neon-Connection-String": DATABASE_URL})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read() or b"{}")

def _db_init():
    global _db_ready
    if not DATABASE_URL or _db_ready:
        return bool(DATABASE_URL)
    _neon_sql("CREATE TABLE IF NOT EXISTS orders ("
              "order_id TEXT PRIMARY KEY, status TEXT, total_usd INT, "
              "total_stars INT, contact TEXT, data JSONB, created_at TIMESTAMPTZ DEFAULT now())")
    _db_ready = True
    return True

def db_save_order(order):
    if not _db_init():
        return False
    _neon_sql("INSERT INTO orders (order_id,status,total_usd,total_stars,contact,data) "
              "VALUES ($1,$2,$3,$4,$5,$6::jsonb) ON CONFLICT (order_id) DO NOTHING",
              [order["order_id"], order["status"], order["total_usd"],
               order["total_stars"], order.get("contact", ""), json.dumps(order)])
    return True

def db_get_order(oid):
    if not _db_init():
        return None
    rows = _neon_sql("SELECT data FROM orders WHERE order_id=$1", [oid]).get("rows") or []
    if not rows:
        return None
    data = rows[0].get("data")
    return json.loads(data) if isinstance(data, str) else data

def payload(path):
    now = datetime.now(TZ).isoformat()
    if path in ("/", "/health"):
        return {"service": "muse-ai-backend", "status": "ok",
                "region": "virginia-us-east", "timezone": "America/New_York",
                "time_us_east": now, "uptime_seconds": int(time.time() - START)}
    if path == "/api/status":
        return {"company": "MUSE AI COMPANY", "status": "ok", "mode": "sandbox",
                "payments": "disabled-sandbox-only", "order_storage": "postgres" if DATABASE_URL else "memory", "time_us_east": now,
                "endpoints": ["/health", "/api/status", "/api/products", "POST /api/orders", "GET /api/orders/<id>", "/api/income/*", "POST /telegram/webhook", "/api/telegram/*", "/api/clouds/status", "/login/google/<1-5>", "/oauth/callback", "/login/dropbox/<1-3>", "/oauth/dropbox/callback", "/connect/terabox/<1-5>"]}
    if path == "/api/products":
        return {"products": PRODUCTS, "count": len(PRODUCTS),
                "currency": ["USD", "Telegram Stars"], "mode": "sandbox"}
    return None

class Handler(BaseHTTPRequestHandler):
    def _send(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Income-Admin")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def _send_raw(self, code, content_type, body, headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
    def do_OPTIONS(self):
        self._send({"ok": True})
    def do_GET(self):
        path = self.path.split("?")[0].rstrip("/") or "/"
        if path.startswith("/api/income"):
            if income_cloud is None:
                self._send({"error": "income module unavailable"}, 503); return
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            code, data = income_cloud.handle("GET", path, query, None, dict(self.headers))
            self._send(data, code); return
        if path.startswith("/api/telegram"):
            if telegram_webhook is None:
                self._send({"error": "webhook module unavailable"}, 503); return
            code, data = telegram_webhook.handle_admin("GET", path, dict(self.headers))
            self._send(data, code); return
        if path in ("/api/clouds/status", "/oauth/callback",
                    "/oauth/dropbox/callback", "/login/dropbox") or \
                path.startswith("/login/google/") or \
                path.startswith("/login/dropbox/") or \
                path.startswith("/connect/terabox/"):
            if cloud_backup_web is None:
                self._send({"error": "cloud backup module unavailable"}, 503); return
            try:
                query = urllib.parse.parse_qs(
                    urllib.parse.urlparse(self.path).query)
                code, ctype, body, headers = cloud_backup_web.handle_get(
                    path, query)
                self._send_raw(code, ctype, body, headers)
            except Exception:
                self._send({"error": "cloud backup error"}, 500)
            return
        if path.startswith("/api/orders/"):
            oid = path.rsplit("/", 1)[-1]
            try:
                order = db_get_order(oid)
            except Exception:
                order = None
            if order is None:
                with LOCK:
                    order = ORDERS.get(oid)
            self._send(order or {"error": "order not found"}, 200 if order else 404)
            return
        data = payload(path)
        self._send(data or {"error": "not found"}, 200 if data else 404)
    def do_POST(self):
        path = self.path.split("?")[0].rstrip("/") or "/"
        if path == "/telegram/webhook" or path.startswith("/api/telegram"):
            if telegram_webhook is None:
                self._send({"error": "webhook module unavailable"}, 503); return
            try:
                length = min(int(self.headers.get("Content-Length", 0)), 262144)
                req = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                self._send({"error": "invalid json"}, 400); return
            if path == "/telegram/webhook":
                code, data = telegram_webhook.handle_webhook(dict(self.headers), req)
            else:
                code, data = telegram_webhook.handle_admin("POST", path, dict(self.headers))
            self._send(data, code); return
        if path.startswith("/api/income"):
            if income_cloud is None:
                self._send({"error": "income module unavailable"}, 503); return
            try:
                length = min(int(self.headers.get("Content-Length", 0)), 65536)
                req = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                self._send({"error": "invalid json"}, 400); return
            code, data = income_cloud.handle("POST", path, {}, req, dict(self.headers))
            self._send(data, code); return
        if path.startswith("/connect/terabox/"):
            # Owner pastes his TeraBox cookie here; it must never be
            # logged or echoed. Body cap + isolated handler.
            if cloud_backup_web is None:
                self._send({"error": "cloud backup module unavailable"}, 503); return
            try:
                length = int(self.headers.get("Content-Length", 0))
            except Exception:
                length = 0
            if length > 16384:
                self._send({"error": "body too large"}, 413); return
            try:
                body = self.rfile.read(max(length, 0))
                code, ctype, resp, headers = cloud_backup_web.handle_post(
                    path, body,
                    client_ip=(self.client_address[0]
                               if self.client_address else None))
                self._send_raw(code, ctype, resp, headers)
            except Exception:
                self._send({"error": "cloud backup error"}, 500)
            return
        if path != "/api/orders":
            self._send({"error": "not found"}, 404); return
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 16384)
            req = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            self._send({"error": "invalid json"}, 400); return
        items = req.get("items")
        if not isinstance(items, list) or not items or len(items) > 20:
            self._send({"error": "items must be a non-empty list"}, 400); return
        by_id = {p["id"]: p for p in PRODUCTS}
        chosen = [by_id.get(str(i)) for i in items]
        if any(c is None for c in chosen):
            self._send({"error": "unknown product id"}, 400); return
        order = {
            "order_id": "MUSE-" + secrets.token_hex(4).upper(),
            "status": "pending_payment", "mode": "sandbox",
            "items": [{"id": c["id"], "name": c["name"], "price_usd": c["price_usd"], "price_stars": c["price_stars"]} for c in chosen],
            "total_usd": sum(c["price_usd"] for c in chosen),
            "total_stars": sum(c["price_stars"] for c in chosen),
            "contact": str(req.get("contact", ""))[:200],
            "created_us_east": datetime.now(TZ).isoformat(),
            "note": "Sandbox order. Pay via Telegram Stars in the bot, or crypto in bot chat.",
        }
        with LOCK:
            ORDERS[order["order_id"]] = order
        try:
            order["stored"] = "postgres" if db_save_order(order) else "memory"
        except Exception:
            order["stored"] = "memory"
        self._send(order, 201)
    def log_message(self, *args):
        pass

if __name__ == "__main__":
    if income_cloud is not None:
        try:
            income_cloud.start_scheduler()
        except Exception:
            pass
    if telegram_webhook is not None:
        def _auto_webhook():
            try:
                print(telegram_webhook.maybe_auto_setup_webhook(), flush=True)
            except Exception as e:
                print("auto webhook error:", e, flush=True)
        threading.Thread(target=_auto_webhook, daemon=True).start()
    if cloud_backup_web is not None:
        def _cloud_scheduler():
            try:
                print(cloud_backup_web.start_scheduler_if_configured(),
                      flush=True)
            except Exception as e:
                print("cloud backup scheduler error:", type(e).__name__,
                      flush=True)
        threading.Thread(target=_cloud_scheduler, daemon=True).start()
        def _mail_watcher():
            try:
                import cloud_telegram
                # leftover backup marker = previous run died mid-backup
                cloud_telegram.check_interrupted_backup()
                # unfinished transfer job = previous process died
                # mid-transfer (redeploy/spin-down) -> auto-resume
                print("transfer resume check:",
                      cloud_telegram.maybe_resume_transfer(boot=True),
                      flush=True)
                print(cloud_telegram.start_mail_watcher_if_configured(),
                      flush=True)
            except Exception as e:
                print("mail watcher error:", type(e).__name__, flush=True)
        threading.Thread(target=_mail_watcher, daemon=True).start()
    port = int(os.environ.get("PORT", "10000"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
