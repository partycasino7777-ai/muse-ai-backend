import time
try:
    import requests
except ImportError:
    requests=None

HELP=("🤖 Google -> Blomp/Dropbox/TeraBox Backup Bot\n/status — service + storage status\n"
      "/clouds — Google usage + all destination clouds\n/accounts — destination clouds\n"
      "/backup — Gmail backup to cloud with most free space\n"
      "/google — connected Google accounts + login links (slot 1-5)\n"
      "/transfer-google — transfer Google Drive files out to clouds\n"
      "/overflow — run overflow check now (full cloud -> cloud with space)\n"
      "/transfer — rebalance largest file between clouds\n"
      "/verify — checksum verify all backups\n/report — daily report\n/alerts — storage alerts")

class TelegramBot:
    """Raw Bot API long-polling, owner-only."""
    def __init__(self, token, owner_chat, service, http=None):
        self.token=token; self.owner=str(owner_chat); self.service=service
        self.http=http or requests; self.offset=0
    def api(self, method, **kw):
        r=self.http.post(f"https://api.telegram.org/bot{self.token}/{method}", json=kw, timeout=40)
        return r.json()
    def send(self, text, chat=None):
        return self.api("sendMessage", chat_id=chat or self.owner, text=text)
    def handle(self, update):
        msg=update.get("message") or {}
        chat=str((msg.get("chat") or {}).get("id",""))
        text=(msg.get("text") or "").strip()
        if chat!=self.owner:
            return None  # owner-only: silently ignore others
        cmd=text.split()[0].lower() if text else ""
        try:
            if cmd=="/status": reply="✅ Running\n"+self.service.accounts_report()
            elif cmd=="/accounts": reply=self.service.accounts_report()
            elif cmd=="/clouds": reply=self.service.clouds_report()
            elif cmd=="/google":
                reply=self.service.google_login_report()
            elif cmd=="/transfer-google":
                r=self.service.transfer_google_drive()
                reply=(f"📤 Google Drive transfer: {len(r['moved'])} moved+verified, "
                       f"{r['skipped']} skipped, {len(r['failed'])} failed. "
                       f"Google originals kept — cleanup needs your approval "
                       f"({r['pending_cleanup']} pending).")
            elif cmd=="/overflow":
                r=self.service.overflow_check(); reply=r["message"]
            elif cmd=="/backup":
                r=self.service.run_backup()
                reply=f"✅ Backup done: {r['new']} new, {r['skipped']} skipped, {r['verified']} verified, {r['large_attachments']} large attachments"
            elif cmd=="/transfer":
                r=self.service.rebalance_largest()
                reply=f"🔁 Transferred {r['key']} ({r['size']} bytes), verified={r['verified']}" if r else "Nothing to transfer."
            elif cmd=="/verify":
                r=self.service.verify_all(); reply=f"🔐 Verify: {r['ok']} OK, {r['fail']} failed"
            elif cmd=="/report": reply=self.service.daily_report()
            elif cmd=="/alerts":
                a=self.service.storage_alerts(); reply="\n".join(a) if a else "✅ No storage alerts."
            else: reply=HELP
        except Exception as e:
            reply=f"❌ Error: {e}"
        self.send(reply, chat); return reply
    def poll_once(self):
        data=self.api("getUpdates", offset=self.offset, timeout=30)
        for update in data.get("result",[]):
            self.offset=update["update_id"]+1; self.handle(update)
    def run_forever(self):
        while True:
            try: self.poll_once()
            except Exception: time.sleep(5)  # auto-recover; systemd/Docker also restarts
