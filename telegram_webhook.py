"""Cloud Telegram webhook receiver for the existing @Museaiagent11_bot.

Migration model (exactly ONE update receiver at any time):
  1. Deploy backend with this module (webhook disabled until env set).
  2. Owner sets Render env: TG_TOKEN, TG_CHAT, TELEGRAM_WEBHOOK_SECRET,
     INCOME_ADMIN_TOKEN (values only in Render, never chat/repo).
  3. Admin POST /api/telegram/setup-webhook -> setWebhook. Telegram then
     stops serving getUpdates; the phone poller gets 409 Conflict and
     switches to sync-only mode (income sync + phone-action execution).
  4. Verify /income with the phone offline.
  5. Rollback: admin POST /api/telegram/rollback-webhook (deleteWebhook),
     then restart the phone runner — polling resumes, nothing else changes.

Security: POST /telegram/webhook requires header
X-Telegram-Bot-Api-Secret-Token == env TELEGRAM_WEBHOOK_SECRET
(hmac compare; 503 when env unset). update_id dedupe is persistent
(Neon processed_updates via income_cloud). Income/phone commands are
owner-only (chat id == TG_CHAT). Public: /start /help /shop /paysupport.
The bot token is read from env per call and never logged or returned.
Stdlib only, $0, no new bot.
"""
import hashlib, hmac, json, os, time
import urllib.parse, urllib.request

import income_cloud
try:
    import cloud_telegram
except Exception:  # cloud commands must never break existing commands
    cloud_telegram = None

SHOP_URL = "https://muse-ai-company.web.app/"
DEFAULT_BASE = "https://muse-ai-backend-mnma.onrender.com"

MENU = [
    ("💰 Income Dashboard", "dashboard"), ("🌐 Internet Research", "research"),
    ("🔍 Discover Opportunities", "discover"), ("📢 Ads Management", "ads"),
    ("📱 Social Media Management", "social"), ("📣 Telegram Channel Manager", "channel"),
    ("👥 Telegram Group Manager", "group"), ("🤖 Bot Monetization", "bot"),
    ("🔗 Affiliate Marketing", "affiliate"), ("📝 Content Automation", "content"),
    ("📈 Traffic Analytics", "traffic"), ("💵 Earnings Report", "earnings"),
    ("🏦 Withdrawal Information", "withdrawal"), ("⚙️ Automation Settings", "settings"),
    ("🛠 Auto Repair", "autofix"), ("📊 System Status", "system"),
    ("⏸ Pause Automation", "pause"), ("▶️ Resume Automation", "resume"),
    ("🔴 Emergency Stop", "stopall"),
]
# NOTE: /storage is the CLOUD storage report (owner request 2026-12-31:
# everything from Telegram); phone storage moved to /phonestorage.
PHONE_COMMANDS = ("/status", "/battery", "/phonestorage", "/pending",
                  "/tick", "/disable", "/enable", "/forcestop",
                  "/uninstall", "/pause", "/resume")
CLOUD_COMMANDS = ("/clouds", "/google", "/mail", "/backup", "/overflow",
                  "/storage", "/alerts", "/cloudhelp", "/transfermail",
                  "/automail", "/transfer")
INCOME_COMMANDS = {
    "/income": None, "/dashboard": "dashboard", "/research": "research",
    "/discover": "discover", "/opportunities": "opp", "/platforms": "social",
    "/accounts": "social", "/monetization": "bot", "/ads": "ads",
    "/traffic": "traffic", "/content": "content", "/affiliate": "affiliate",
    "/sponsors": "affiliate", "/earnings": "earnings", "/today": "earnings",
    "/weekly": "earnings", "/monthly": "earnings", "/balance": "earnings",
    "/withdrawable": "withdrawal", "/performance": "earnings",
    "/errors": "autofix", "/autofix": "autofix", "/expand": "discover",
    "/runall": "system", "/report": "earnings", "/settings": "settings",
    "/stopall": "stopall", "/ads_pause": "pause", "/ads_resume": "resume",
}
HELP_PUBLIC = ("🤖 Muse AI — digital marketing services & shop\n"
               "/shop — open the shop\n/paysupport — payment help\n"
               "/help — this list")
HELP_OWNER = (HELP_PUBLIC + "\n\nOwner:\n/income — income control panel (19 sections)\n"
              "/earnings /opportunities /discover /report\n"
              "☁️ Cloud: /clouds /storage /google /mail /backup /overflow\n"
              "/alerts /cloudhelp — sob cloud + mail Telegram theke\n"
              "/transfermail <from_slot> <to_slot> — ek mail theke onno\n"
              "mail-e sob mail+Drive copy (confirm button lagbe)\n"
              "/automail <from> <to> on|off — purono mail-e notun mail\n"
              "ashle auto-copy\n"
              "/status /battery /phonestorage /pending /tick — queued to phone\n"
              "/disable /enable /forcestop <pkg> — queued to phone\n"
              "/uninstall <pkg> — RED, approve button first\n"
              "/pause /resume — phone automation (queued)\n"
              "/stopall — emergency stop income automation\n"
              "Banking apps (Nagad/bKash) are excluded — never touched.")


def _env(name):
    return os.environ.get(name, "").strip()


def owner_chat():
    return _env("TG_CHAT")


def public_base():
    return (_env("PUBLIC_BASE_URL") or DEFAULT_BASE).rstrip("/")


def webhook_enabled():
    return bool(_env("TELEGRAM_WEBHOOK_SECRET") and _env("TG_TOKEN"))


def _secret_token():
    """Telegram requires secret_token ASCII-alphanumeric 1-256 chars.
    Owner may set any secret in env; derive a valid token from it so
    setup never fails on format. Verification uses the same derivation."""
    raw = _env("TELEGRAM_WEBHOOK_SECRET")
    if not raw:
        return ""
    return hashlib.sha256(raw.encode()).hexdigest()


def maybe_auto_setup_webhook():
    """On startup, if owner set TELEGRAM_RECEIVER=cloud plus TG_TOKEN and
    TELEGRAM_WEBHOOK_SECRET in host env, register the webhook directly.
    This avoids needing the admin token shared anywhere. Returns status."""
    if _env("TELEGRAM_RECEIVER").lower() != "cloud":
        return "skipped: receiver is phone"
    if not webhook_enabled():
        return "skipped: TG_TOKEN/TELEGRAM_WEBHOOK_SECRET not set"
    try:
        tg_call("setWebhook",
                url=public_base() + "/telegram/webhook",
                secret_token=_secret_token(),
                allowed_updates=["message", "callback_query"],
                drop_pending_updates=False)
        return "webhook set"
    except Exception as e:
        return f"webhook setup failed: {e}"


def tg_call(method, **kw):
    """Telegram Bot API call. Token from env, never logged.
    Tests monkeypatch this function."""
    token = _env("TG_TOKEN")
    if not token:
        raise RuntimeError("TG_TOKEN not set in host env")
    data = urllib.parse.urlencode(
        {k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
         for k, v in kw.items() if v is not None}).encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/{method}", data=data)
    with urllib.request.urlopen(req, timeout=20) as r:
        resp = json.loads(r.read() or b"{}")
    if not resp.get("ok"):
        raise RuntimeError(f"Telegram {method} failed: "
                           f"{resp.get('description', 'unknown')}")
    return resp


def _send(chat_id, text, keyboard=None):
    kw = dict(chat_id=chat_id, text=text[:4000])
    if keyboard:
        kw["reply_markup"] = keyboard
    return tg_call("sendMessage", **kw)


def _edit_or_send(chat_id, message_id, text, keyboard=None):
    kw = dict(chat_id=chat_id, text=text[:4000])
    if keyboard:
        kw["reply_markup"] = keyboard
    if message_id:
        try:
            return tg_call("editMessageText", message_id=message_id, **kw)
        except Exception:
            pass  # fall through to a fresh message
    return tg_call("sendMessage", **kw)


def menu_keyboard():
    rows = [[{"text": "☁️ Clouds", "callback_data": "cloud:clouds"},
             {"text": "📧 Mail", "callback_data": "cloud:mail"}]]
    for i in range(0, len(MENU), 2):
        rows.append([{"text": label, "callback_data": f"inc:{key}"}
                     for label, key in MENU[i:i + 2]])
    return {"inline_keyboard": rows}


def _back_keyboard(extra_rows=None):
    rows = list(extra_rows or [])
    rows.append([{"text": "⬅️ Back to menu", "callback_data": "inc:menu"}])
    return {"inline_keyboard": rows}


def _status_line():
    dash = income_cloud.dashboard()
    return (f"Status: {dash['status']} · Budget $0 · "
            f"Confirmed ${dash['earnings']['confirmed']:.2f} · "
            f"Publishing {'ON' if dash['publishing_enabled'] else 'OFF'} · "
            f"Storage {dash['persistence']}")


def menu_text():
    return ("💰 Muse24 Income — @Museaiagent11_bot (cloud webhook)\n"
            + _status_line()
            + "\n$0 budget · no fake traffic/spam · owner-only")


def _fmt_value(v, depth=0):
    if isinstance(v, dict):
        if depth > 1:
            return json.dumps(v, ensure_ascii=False)[:300]
        return "\n".join(f"  {k}: {_fmt_value(val, depth + 1)}"
                         for k, val in list(v.items())[:12])
    if isinstance(v, list):
        if not v:
            return "—"
        return "\n".join("  • " + _fmt_value(i, depth + 1)[:200]
                         for i in v[:6])
    return str(v)


def section_text(key):
    """Apply pause/resume/stopall state change, then render the section
    from income_cloud real data."""
    if key in ("pause", "resume", "stopall"):
        income_cloud.apply_automation(key)
    sec = income_cloud.section(key)
    if sec is None:
        return None
    lines = [sec["title"], _status_line(), ""]
    data = sec.get("data") or {}
    if key == "dashboard":
        e = data.get("earnings", {})
        lines += [f"Opportunities: {data.get('opportunities_count')} · "
                  f"Queue: {data.get('queue_count')} · "
                  f"Leads: {data.get('leads_count')}", "",
                  "Earnings (ledger only):"] + \
                 [f"  {t.capitalize()}: ${e.get(t, 0):.2f}"
                  for t in income_cloud.TYPES] + ["", "Top pending:"] + \
                 [f"• {o.get('platform')} [{o.get('verdict')}]: "
                  f"{o.get('owner_next_step')}"
                  for o in data.get("top_opportunities", [])]
    elif key == "earnings":
        for period in ("today", "weekly", "monthly", "lifetime"):
            e = data.get(period, {})
            lines.append(f"{period.capitalize()}: confirmed "
                         f"${e.get('confirmed', 0):.2f} · withdrawable "
                         f"${e.get('withdrawable', 0):.2f} · estimated "
                         f"${e.get('estimated', 0):.2f} · withdrawn "
                         f"${e.get('withdrawn', 0):.2f}")
    elif key in ("pause", "resume", "stopall"):
        lines.append(f"Automation is now {income_cloud.status_word()}.")
    else:
        lines.append(_fmt_value(data))
    for b in sec.get("blockers") or []:
        lines.append(f"\n⚠️ {b}")
    if sec.get("next_action"):
        lines.append(f"\nNext: {sec['next_action']}")
    return "\n".join(lines)[:4000]


def opportunities_page(page=0):
    rows = income_cloud.store()["opportunities"]
    per = 5
    pages = max(1, (len(rows) + per - 1) // per)
    page = max(0, min(page, pages - 1))
    lines = [f"🔍 Opportunities ({len(rows)}) — page {page + 1}/{pages}",
             _status_line(), ""]
    for o in rows[page * per:(page + 1) * per]:
        lines.append(f"• {o.get('platform')} [{o.get('verdict')}, "
                     f"fit {o.get('fit_score')}]\n"
                     f"  BD: {o.get('bangladesh_status')} · "
                     f"Min: {o.get('min_withdrawal')}\n"
                     f"  Next: {o.get('owner_next_step')}")
    nav = []
    if page > 0:
        nav.append({"text": "⬅️ Prev", "callback_data": f"inc:opp:{page - 1}"})
    if page < pages - 1:
        nav.append({"text": "Next ➡️", "callback_data": f"inc:opp:{page + 1}"})
    return "\n".join(lines)[:4000], _back_keyboard([nav] if nav else None)


# Extra bot admins (owner request 2026-12-31): his other Telegram
# account @chimesell1 gets the same command access as the owner chat.
# Telegram's `from.username` cannot be spoofed by another account.
# Env TG_ADMIN_USERS (comma list, with/without @) adds more usernames;
# TG_ADMIN_IDS adds numeric user ids. Notifications still go to TG_CHAT.
_DEFAULT_ADMIN_USERS = {"chimesell1"}


def _admin_users():
    users = set(_DEFAULT_ADMIN_USERS)
    for part in _env("TG_ADMIN_USERS").split(","):
        part = part.strip().lstrip("@").lower()
        if part:
            users.add(part)
    return users


def _is_owner(chat_id, user=None):
    owner = owner_chat()
    if owner and str(chat_id) == owner:
        return True
    user = user or {}
    username = str(user.get("username") or "").strip().lstrip("@").lower()
    if username and username in _admin_users():
        return True
    uid = str(user.get("id") or "")
    admin_ids = {x.strip() for x in _env("TG_ADMIN_IDS").split(",") if x.strip()}
    return bool(uid) and uid in admin_ids


def _queue_phone(chat_id, cmd, arg):
    action = cmd.lstrip("/")
    tier = "RED" if cmd == "/uninstall" else \
        "YELLOW" if cmd in ("/disable", "/enable") else "GREEN"
    row, created = income_cloud.enqueue_phone_action(
        action, {"arg": arg, "command": cmd},
        dedupe_key=f"phone:{action}:{arg}:{int(time.time()) // 60}",
        tier=tier)
    return (f"📱 Queued for phone sync: {cmd} {arg}".rstrip()
            + f"\nAction {row['id']} ({tier}) — phone executes it when it "
              "next syncs. Cloud cannot touch the phone directly; "
              "banking apps (Nagad/bKash) stay excluded.")


def handle_message(msg):
    chat_id = str((msg.get("chat") or {}).get("id", ""))
    text = str(msg.get("text") or "").strip()
    parts = text.split()
    cmd = parts[0].split("@")[0].lower() if parts else ""
    arg = parts[1] if len(parts) > 1 else ""
    owner = _is_owner(chat_id, msg.get("from"))
    if owner and cloud_telegram is not None:
        try:
            cloud_telegram.register_admin_chat(
                chat_id, (msg.get("from") or {}).get("username"))
        except Exception:
            pass

    if cmd in ("/start", "/help"):
        _send(chat_id, HELP_OWNER if owner else HELP_PUBLIC)
    elif cmd == "/shop":
        _send(chat_id, "🛍️ Muse AI Shop — digital marketing services.\n"
                       "Digital items: Telegram Stars. Crypto verified on-chain.",
              {"inline_keyboard": [[{"text": "Open Shop",
                                     "web_app": {"url": SHOP_URL}}]]})
    elif cmd == "/paysupport":
        _send(chat_id, "💳 Payment help: digital items are paid with Telegram "
                       "Stars in the shop; crypto (USDT/TON/TRX) is verified "
                       "on-chain. For a refund/problem, reply here with your "
                       "order ID — the owner will review it.")
    elif cmd in CLOUD_COMMANDS:
        if not owner:
            _send(chat_id, "🔒 Owner-only command.")
            return "rejected: non-owner"
        if cloud_telegram is None:
            _send(chat_id, "⚠️ Cloud module unavailable — /income cholche, "
                           "cloud pore abar try koro.")
            return "cloud module unavailable"
        try:
            text_out, kb = cloud_telegram.handle_cloud_command(
                cmd, " ".join(parts[1:]))
        except Exception as e:  # cloud failure never breaks other commands
            text_out, kb = (f"⚠️ Cloud command-e somossa "
                            f"({type(e).__name__}) — kichu delete hoy ni, "
                            "abar try koro."), None
        _send(chat_id, text_out, kb)
    elif cmd in INCOME_COMMANDS or cmd in PHONE_COMMANDS:
        if not owner:
            _send(chat_id, "🔒 Owner-only command.")
            return "rejected: non-owner"
        if cmd in PHONE_COMMANDS:
            if cmd in ("/disable", "/enable", "/forcestop", "/uninstall") \
                    and not arg:
                _send(chat_id, f"Package name dao: {cmd} com.example.app")
            elif cmd == "/uninstall":
                _send(chat_id,
                      f"🔴 RED: uninstall {arg}?\nNothing runs until you "
                      "approve. Banking apps (Nagad/bKash) are excluded.",
                      {"inline_keyboard": [[
                          {"text": "✅ Approve uninstall",
                           "callback_data": f"phone_approve:uninstall:{arg}"},
                          {"text": "❌ Reject",
                           "callback_data": "phone_reject:uninstall"}]]})
            else:
                _send(chat_id, _queue_phone(chat_id, cmd, arg))
        elif cmd == "/income":
            _send(chat_id, menu_text(), menu_keyboard())
        elif INCOME_COMMANDS[cmd] == "opp":
            text_out, kb = opportunities_page(0)
            _send(chat_id, text_out, kb)
        else:
            _send(chat_id, section_text(INCOME_COMMANDS[cmd]),
                  _back_keyboard())
    elif cmd.startswith("/"):
        _send(chat_id, "Bujhlam na. " + (HELP_OWNER if owner else HELP_PUBLIC))
    elif owner and text:
        income_cloud.log_activity("owner_note", text[:200])
        _send(chat_id, "📝 Note saved in cloud activity log. "
                       "Income panel: /income")
    return f"cmd {cmd or 'text'}"


def handle_callback(cb):
    msg = cb.get("message") or {}
    chat_id = str((msg.get("chat") or {}).get("id", ""))
    message_id = msg.get("message_id")
    data = str(cb.get("data") or "")

    def answer(text=""):
        try:
            tg_call("answerCallbackQuery", callback_query_id=cb.get("id"),
                    text=text[:190])
        except Exception:
            pass

    if cloud_telegram is not None:
        try:
            cloud_telegram.register_admin_chat(
                chat_id, (cb.get("from") or {}).get("username"))
        except Exception:
            pass
    if not _is_owner(chat_id, cb.get("from")):
        answer("Owner only")
        return "rejected: non-owner"
    if data.startswith("phone_approve:"):
        _, action, arg = (data.split(":", 2) + ["", ""])[:3]
        _edit_or_send(chat_id, message_id, _queue_phone(chat_id, "/" + action, arg))
        answer("Queued")
        return f"phone approve {action}"
    if data.startswith("phone_reject:"):
        _edit_or_send(chat_id, message_id, "❌ Rejected — nothing queued.")
        answer("Rejected")
        return "phone reject"
    if data.startswith("cloud_transfer_approve:") or \
            data.startswith("cloud_transfer_reject:"):
        if cloud_telegram is None:
            answer("Cloud module unavailable")
            return "cloud module unavailable"
        if data.startswith("cloud_transfer_reject:"):
            _edit_or_send(chat_id, message_id,
                          "❌ Mail transfer batil — kichui copy/delete "
                          "hoy ni.")
            answer("Rejected")
            return "transfer reject"
        try:
            _, from_slot, to_slot = data.split(":", 2)
            text_out = cloud_telegram.start_transfer_background(
                int(from_slot), int(to_slot))
        except Exception as e:
            text_out = (f"⚠️ Transfer chalu hoy ni ({type(e).__name__}) — "
                        "kichu delete hoy ni.")
        _edit_or_send(chat_id, message_id, text_out)
        answer("Transfer started")
        return "transfer approve"
    if data.startswith("cloud:"):
        if cloud_telegram is None:
            answer("Cloud module unavailable")
            return "cloud module unavailable"
        cmd = "/" + data.split(":", 1)[1]
        try:
            text_out, kb = cloud_telegram.handle_cloud_command(cmd)
        except Exception as e:
            text_out, kb = (f"⚠️ Cloud command-e somossa "
                            f"({type(e).__name__})."), None
        _edit_or_send(chat_id, message_id, text_out,
                      kb or cloud_telegram.cloud_menu_keyboard())
        answer()
        return f"cloud {cmd}"
    if data == "inc:menu":
        _edit_or_send(chat_id, message_id, menu_text(), menu_keyboard())
        answer()
        return "menu"
    if data.startswith("inc:opp:"):
        try:
            page = int(data.rsplit(":", 1)[1])
        except ValueError:
            page = 0
        text_out, kb = opportunities_page(page)
        _edit_or_send(chat_id, message_id, text_out, kb)
        answer()
        return f"opp page {page}"
    if data.startswith("inc:"):
        key = data[4:]
        if key not in income_cloud.SECTION_KEYS:
            answer("Unknown section")
            return "unknown section"
        _edit_or_send(chat_id, message_id, section_text(key),
                      _back_keyboard())
        answer()
        return f"section {key}"
    answer("Unknown button")
    return "unknown callback"


def handle_update(update):
    """Process one Telegram update (already secret-verified + deduped)."""
    if update.get("callback_query"):
        return handle_callback(update["callback_query"])
    if update.get("message"):
        return handle_message(update["message"])
    return "ignored update type"


def handle_webhook(headers, body):
    """Returns (status_code, dict). Always 200 after handling so
    Telegram does not retry; duplicates are acknowledged and skipped."""
    secret = _env("TELEGRAM_WEBHOOK_SECRET")
    if not secret or not _env("TG_TOKEN"):
        return 503, {"error": "webhook disabled: TG_TOKEN/"
                              "TELEGRAM_WEBHOOK_SECRET not set in host env"}
    got = ""
    for k, v in (headers or {}).items():
        if k.lower() == "x-telegram-bot-api-secret-token":
            got = v
    if not (hmac.compare_digest(got, _secret_token())
            or hmac.compare_digest(got, secret)):
        return 401, {"error": "bad webhook secret"}
    update = body or {}
    update_id = update.get("update_id")
    if update_id is not None and not income_cloud.claim_update(update_id):
        return 200, {"ok": True, "duplicate": True}
    try:
        result = handle_update(update)
        income_cloud.log_activity("webhook", result)
        return 200, {"ok": True, "result": result}
    except Exception as e:  # ack anyway; error is logged, no retry storm
        income_cloud.log_activity("webhook_error", type(e).__name__)
        return 200, {"ok": True, "error": type(e).__name__}


# --- Admin: migration / rollback / status (X-Income-Admin) ---
def _admin(headers):
    return income_cloud._admin_ok(headers)


def handle_admin(method, path, headers):
    ok, code, err = _admin(headers)
    if not ok:
        return code, {"error": err}
    if method == "POST" and path == "/api/telegram/setup-webhook":
        if not webhook_enabled():
            return 503, {"error": "set TG_TOKEN + TELEGRAM_WEBHOOK_SECRET "
                                  "in Render env first"}
        resp = tg_call("setWebhook",
                       url=public_base() + "/telegram/webhook",
                       secret_token=_secret_token(),
                       allowed_updates=["message", "callback_query"],
                       drop_pending_updates=False)
        income_cloud.log_activity("webhook_setup", public_base())
        return 200, {"ok": True, "webhook_url": public_base() + "/telegram/webhook",
                     "telegram": resp.get("result"),
                     "note": "Phone getUpdates now returns 409; phone "
                             "runner switches to sync-only. Verify /income "
                             "with phone offline."}
    if method == "POST" and path == "/api/telegram/rollback-webhook":
        resp = tg_call("deleteWebhook", drop_pending_updates=False)
        income_cloud.log_activity("webhook_rollback", "deleteWebhook")
        return 200, {"ok": True, "telegram": resp.get("result"),
                     "note": "Webhook removed. Restart phone runner to "
                             "resume polling as sole receiver."}
    if method == "GET" and path == "/api/telegram/status":
        info = None
        if _env("TG_TOKEN"):
            try:
                info = tg_call("getWebhookInfo").get("result")
            except Exception as e:
                info = {"error": type(e).__name__}
        return 200, {"webhook_enabled": webhook_enabled(),
                     "receiver_env": income_cloud.receiver_mode(),
                     "owner_chat_set": bool(owner_chat()),
                     "webhook_info": info,
                     "table_counts": income_cloud.table_counts(),
                     "persistence": income_cloud.store().get("persistence")}
    return 404, {"error": "not found"}
