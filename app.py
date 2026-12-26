"""MUSE AI COMPANY backend (starter) - stdlib only, fits Render free tier.
No secrets, no real-money payments. Sandbox/catalog API only."""
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone, timedelta
try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo(os.environ.get("TZ", "America/New_York"))
except Exception:
    TZ = timezone(timedelta(hours=-5), "EST")
START = time.time()

PRODUCTS = [
    {"id": 1, "name": "Facebook Page Setup + Optimization", "price_usd": 15, "price_stars": 750},
    {"id": 2, "name": "Social Media Management Monthly", "price_usd": 99, "price_stars": 4950},
    {"id": 3, "name": "Facebook Ads Campaign Setup", "price_usd": 30, "price_stars": 1500},
    {"id": 4, "name": "Business Intro Video", "price_usd": 10, "price_stars": 500},
    {"id": 5, "name": "Logo + Brand Kit", "price_usd": 20, "price_stars": 1000},
    {"id": 6, "name": "30-Day Content Pack", "price_usd": 25, "price_stars": 1250},
    {"id": 7, "name": "Telegram Shop Setup", "price_usd": 50, "price_stars": 2500},
    {"id": 8, "name": "Marketing Consultation (1 hour)", "price_usd": 20, "price_stars": 1000},
]

def payload(path):
    now = datetime.now(TZ).isoformat()
    if path in ("/", "/health"):
        return {"service": "muse-ai-backend", "status": "ok",
                "region": "virginia-us-east", "timezone": "America/New_York",
                "time_us_east": now, "uptime_seconds": int(time.time() - START)}
    if path == "/api/status":
        return {"company": "MUSE AI COMPANY", "status": "ok", "mode": "sandbox",
                "payments": "disabled-sandbox-only", "time_us_east": now,
                "endpoints": ["/health", "/api/status", "/api/products"]}
    if path == "/api/products":
        return {"products": PRODUCTS, "count": len(PRODUCTS),
                "currency": ["USD", "Telegram Stars"], "mode": "sandbox"}
    return None

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0].rstrip("/") or "/"
        data = payload(path)
        if data is None:
            body, code = b'{"error":"not found"}', 404
        else:
            body, code = json.dumps(data).encode(), 200
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
