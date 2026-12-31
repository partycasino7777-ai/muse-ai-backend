import threading, time
from datetime import datetime

class Scheduler:
    """24/7: hourly storage check+alerts, daily backup, daily report."""
    def __init__(self, service, bot=None, config=None):
        self.service=service; self.bot=bot; self.config=config or service.config
        self._last_backup_day=None; self._last_report_day=None; self._last_alert_hour=None
    def tick(self, now=None):
        now=now or datetime.now(); actions=[]
        if self._last_alert_hour!=now.strftime("%Y-%m-%d-%H"):
            self._last_alert_hour=now.strftime("%Y-%m-%d-%H")
            alerts=self.service.storage_alerts(); actions.append("storage-check")
            if alerts and self.bot: self.bot.send("\n".join(alerts))
            try:
                r=self.service.overflow_check(); actions.append("overflow-check")
                if self.bot and (r["moved"] or r["failures"]):
                    self.bot.send("🔁 Overflow:\n"+r["message"])
            except Exception as e:
                if self.bot: self.bot.send(f"❌ Overflow check failed: {e}")
        if now.hour==self.config.backup_hour and self._last_backup_day!=now.date():
            self._last_backup_day=now.date(); self.service.run_backup(); actions.append("backup")
        if now.hour==self.config.report_hour and self._last_report_day!=now.date():
            self._last_report_day=now.date(); actions.append("report")
            if self.bot: self.bot.send(self.service.daily_report())
        return actions
    def run_forever(self):
        while True:
            try: self.tick()
            except Exception as e:
                if self.bot:
                    try: self.bot.send(f"❌ Scheduler error: {e}")
                    except Exception: pass
            time.sleep(60)
    def start_thread(self):
        t=threading.Thread(target=self.run_forever,daemon=True); t.start(); return t
