import logging, os, time, traceback
from .storage import (BlompStorage, pick_account, rank_destinations,
                      put_verified, short_error, transfer, large_files,
                      sha256_bytes)
from .gmail_backup import GmailBackup, GmailApiReader, safe_name
from .google_errors import is_invalid_grant, OversizeError
from .state import State

# Transfer progress must be visible in Render logs (2026-12-31: a
# /transfer run was killed by a redeploy and left no log trace).
# Counts only -- never secret values, never mail content.
logger = logging.getLogger("blomp_backup.service")
if not logger.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("%(asctime)s %(name)s %(message)s"))
    logger.addHandler(_h)
    logger.setLevel(logging.INFO)
    logger.propagate = False

def human(n):
    for u in ["B","KB","MB","GB","TB"]:
        if n<1024: return f"{n:.1f} {u}"
        n/=1024
    return f"{n:.1f} PB"

PROVIDER_ICON={"blomp":"📦","dropbox":"🗃️","terabox":"🧪","google-drive-source":"📧"}

class BackupService:
    """Google (Gmail+Drive) is the SOURCE to empty; destinations are
    Blomp x5 + Dropbox multi + TeraBox multi (experimental, fail-safe).
    Automatic selection = most free space, skipping accounts >= threshold.
    """
    def __init__(self, config, storages=None, state=None, gmail_factory=None,
                 dropbox_storages=None, terabox_storages=None, google_sources=None):
        self.config=config
        self.blomp_storages=storages if storages is not None else [BlompStorage(a,config.endpoint) for a in config.blomp]
        if dropbox_storages is None and getattr(config,"dropbox",None):
            from .dropbox_storage import DropboxStorage
            dropbox_storages=[DropboxStorage(a) for a in config.dropbox]
        if terabox_storages is None and getattr(config,"terabox",None) and getattr(config,"terabox_enabled",False):
            from .terabox_storage import TeraBoxStorage
            terabox_storages=[TeraBoxStorage(a) for a in config.terabox]
        self.dropbox_storages=dropbox_storages or []
        self.terabox_storages=terabox_storages or []
        # all destinations; Google is never in this list
        self.storages=self.blomp_storages+self.dropbox_storages+self.terabox_storages
        if google_sources is None and getattr(config,"google",None):
            from .google_source import GoogleDriveSource
            google_sources=[GoogleDriveSource(a) for a in config.google]
        self.google_sources=google_sources or []
        self.state=state or State(config.state_db)
        self.gmail_factory=gmail_factory

    # -- reports ----------------------------------------------------------
    def _storage_line(self, s):
        icon=PROVIDER_ICON.get(getattr(s,"provider",""),"☁️")
        exp=" (experimental)" if getattr(s,"experimental",False) else ""
        return (f"{icon} [{s.provider}] {s.label}{exp}: {human(s.used_bytes())} / "
                f"{human(s.quota_bytes)} ({s.usage_pct():.1f}% used, {human(s.free_bytes())} free)")
    def accounts_report(self):
        lines=[self._storage_line(s) for s in self.storages]
        return "\n".join(lines) or "No destination clouds configured."
    def clouds_report(self):
        lines=["☁️ Google (source — খালি করা হবে):"]
        if self.google_sources:
            for g in self.google_sources:
                try: lines.append("  "+self._storage_line(g))
                except Exception as e: lines.append(f"  📧 {g.label}: error {e}")
        else:
            lines.append("  (Google Drive source not configured; Gmail IMAP only)")
        lines.append("☁️ Destinations (Blomp/Dropbox/TeraBox):")
        lines.append(self.accounts_report())
        return "\n".join(lines)
    def storage_alerts(self):
        alerts=[]
        for g in self.google_sources:
            try:
                if g.usage_pct()>=self.config.alert_threshold_pct:
                    alerts.append(f"🚨 Google {g.label} is {g.usage_pct():.1f}% full "
                                  f"({human(g.free_bytes())} free) — transfer out needed, "
                                  f"new mail may stop!")
            except Exception as e:
                alerts.append(f"⚠️ Google {g.label} usage check failed: {e}")
        for s in self.storages:
            try:
                if s.usage_pct()>=self.config.alert_threshold_pct:
                    alerts.append(f"⚠️ [{s.provider}] {s.label} is {s.usage_pct():.1f}% full "
                                  f"({human(s.free_bytes())} free) — threshold {self.config.alert_threshold_pct}%")
            except Exception as e:
                alerts.append(f"⚠️ [{s.provider}] {s.label} usage check "
                              f"failed: {short_error(e)}")
        return alerts

    # -- Gmail -> chosen cloud ---------------------------------------------
    def run_backup(self, limit=None, since=None, progress=None):
        """Per-account and per-item failures are counted, never fatal:
        one broken account/destination must not abort the whole run.
        Batch caps from config (messages/account, file bytes) bound
        memory/time; registry dedupe makes the next run continue.
        invalid_grant flags the slot needs_relogin (token kept, other
        accounts continue). progress(slot, stats) is called after each
        account's Gmail phase; callback errors are swallowed."""
        total=[]; covered=set(); account_failures=[]
        needs_relogin=[]; account_stats=[]; skipped_large=[]
        cap_hit=False
        max_messages=(limit if limit is not None else
                      getattr(self.config,"backup_max_messages_per_account",100))
        max_file_bytes=getattr(self.config,"backup_max_file_bytes",
                               50*1024*1024)
        jobs=[]  # (GmailBackup, slot)
        # accounts connected via multiple Google login: Gmail API, no app password
        for ga in getattr(self.config,"google",[]) or []:
            if not getattr(ga,"refresh_token",""): continue
            from .config import GmailAccount
            jobs.append((GmailBackup(
                GmailAccount(ga.index,ga.email,""),self.storages,
                imap_factory=self.gmail_factory,
                large_file_mb=self.config.large_file_mb,
                overflow_threshold_pct=self.config.overflow_threshold_pct,
                google_account=ga, max_messages=max_messages,
                max_file_bytes=max_file_bytes,
                max_list_ids=getattr(self.config,"backup_max_list_ids",5000),
                slot=ga.index), ga.index))
            covered.add((ga.email or "").lower())
        for g in self.config.gmail:
            if (g.email or "").lower() in covered: continue  # API already did it
            jobs.append((GmailBackup(
                g,self.storages,imap_factory=self.gmail_factory,
                large_file_mb=self.config.large_file_mb,
                overflow_threshold_pct=self.config.overflow_threshold_pct,
                max_messages=max_messages, max_file_bytes=max_file_bytes,
                slot=getattr(g,"index",None)), getattr(g,"index",None)))
        known_ids=self.state.known_ids()
        known_gmail_ids=(self.state.known_gmail_ids()
                         if hasattr(self.state,"known_gmail_ids") else set())
        for gb,slot in jobs:
            results=[]; raised=False
            try:
                results=gb.backup(since=since,limit=limit,
                                  known_ids=known_ids,
                                  known_gmail_ids=known_gmail_ids)
            except Exception as e:
                raised=True
                traceback.print_exc()
                if is_invalid_grant(e):
                    # token expired/revoked: flag slot, keep stored
                    # token, skip this account, continue others
                    if slot is not None and slot not in needs_relogin:
                        needs_relogin.append(slot)
                account_failures.append(short_error(e))
                results=getattr(gb,"_partial_results",[]) or []
            stats=dict(getattr(gb,"last_stats",{}) or {})
            stats.setdefault("slot",slot)
            if stats.get("needs_relogin") and slot is not None \
                    and slot not in needs_relogin:
                needs_relogin.append(slot)
            if stats.get("account_error") and not raised:
                # repeated-fetch-failure abort (no exception raised):
                # count once as an account failure
                account_failures.append(stats["account_error"])
            account_stats.append(stats)
            cap_hit=cap_hit or bool(stats.get("cap_hit"))
            for r in results:
                self.state.record(r)
                # remember Gmail API id for verified/skipped mail so
                # later capped runs skip it without downloading;
                # failed/oversize stay unrecorded -> retried later
                if r.get("gmail_id") and not r.get("failed") \
                        and not r.get("skipped_large"):
                    if hasattr(self.state,"record_gmail_id"):
                        self.state.record_gmail_id(r["gmail_id"],
                                                   r.get("message_id",""))
                    known_gmail_ids.add(r["gmail_id"])
                if r.get("message_id"):
                    known_ids.add(r["message_id"])
                if r.get("skipped_large"):
                    skipped_large.append({"name":r.get("name") or
                                          r.get("message_id"),
                                          "size":r.get("size",0),
                                          "slot":slot})
            total+=results
            if progress is not None:
                try: progress(slot,stats)
                except Exception: pass
        new=[r for r in total if not r.get("skipped") and not r.get("failed")
             and not r.get("skipped_large")]
        failed_items=[r for r in total if r.get("failed")]
        first_error=None
        if failed_items:
            first_error=failed_items[0].get("error")
        elif account_failures:
            first_error=account_failures[0]
        self.state.log_run("backup",f"{len(new)} new, "
                           f"{len(failed_items)+len(account_failures)} failed")
        return {"new":len(new),
                "skipped":sum(1 for r in total if r.get("skipped")),
                "failed":len(failed_items)+len(account_failures),
                "failed_accounts":len(account_failures),
                "attachments_failed":sum(r.get("attachments_failed",0) for r in new),
                "first_error":first_error,
                "verified":sum(1 for r in new if r.get("verified")),
                "large_attachments":sum(1 for r in new
                                        for a in r.get("attachments",[]) if a["large"]),
                "skipped_large":skipped_large,
                "cap_hit":cap_hit,
                "needs_relogin":needs_relogin,
                "accounts":account_stats,
                "max_file_bytes":max_file_bytes,
                "max_messages_per_account":max_messages}

    def google_login_report(self):
        """Connected Google accounts + one login link per slot (Telegram /google)."""
        base=(getattr(self.config,"public_base_url","") or "").rstrip("/")
        by_slot={a.index:a for a in getattr(self.config,"google",[]) or []}
        lines=["📧 Google account গুলো (multiple login):"]
        for slot in range(1,51):
            acc=by_slot.get(slot)
            link=f"{base}/login/google/{slot}" if base else f"/login/google/{slot}"
            if acc and acc.refresh_token:
                lines.append(f"  Slot {slot}: ✅ {acc.email or '(email জানা নেই)'}")
            else:
                lines.append(f"  Slot {slot}: ❌ login হয়নি — {link}")
        if base:
            lines.append(f"সব account: {base}/accounts")
        else:
            lines.append("PUBLIC_BASE_URL set করলে এখানে পুরো login link আসবে।")
        lines.append("Drive file transfer করতে: /transfer-google")
        return "\n".join(lines)

    # -- Google Drive -> chosen cloud ---------------------------------------
    def transfer_google_drive(self, limit=None):
        """Move Drive files OUT to the destination with most free space.
        Originals are NOT deleted here; cleanup is separately gated.
        Batch caps: at most backup_max_drive_files_per_run files moved
        per run (limit overrides), files over backup_max_file_bytes
        are recorded skipped_large and never downloaded. invalid_grant
        flags the slot needs_relogin and skips that account only."""
        moved=[]; skipped=0; failed=[]; skipped_large=[]
        needs_relogin=[]; cap_hit=False
        cap=(limit if limit is not None else
             getattr(self.config,"backup_max_drive_files_per_run",10))
        max_file_bytes=getattr(self.config,"backup_max_file_bytes",
                               50*1024*1024)
        for g in self.google_sources:
            slot=getattr(g,"slot",None)
            if slot is None:
                slot=getattr(getattr(g,"account",None),"index",None)
            try: g.max_bytes=max_file_bytes
            except Exception: pass
            try:
                done_ids=self.state.google_transferred_ids(g.label)
                files=sorted(g.list_files(), key=lambda f:(f["modified"],-f["size"]))
            except Exception as e:
                traceback.print_exc()
                if is_invalid_grant(e) and slot is not None \
                        and slot not in needs_relogin:
                    needs_relogin.append(slot)
                failed.append({"name":g.label,"reason":short_error(e),
                               "slot":slot}); continue
            for f in files:
                if f["id"] in done_ids:
                    skipped+=1; continue
                if max_file_bytes and (f.get("size") or 0)>max_file_bytes:
                    # oversize: record, never download, original kept;
                    # does not consume the moved-files batch cap
                    skipped_large.append({"name":f["name"],
                                          "size":f["size"],"slot":slot})
                    continue
                if cap is not None and len(moved)>=cap:
                    cap_hit=True; break
                try:
                    data=g.download(f["id"], f["mime"])
                except OversizeError as e:
                    skipped_large.append({"name":f["name"],
                                          "size":e.size,"slot":slot})
                    continue
                except Exception as e:
                    traceback.print_exc()
                    if is_invalid_grant(e):
                        if slot is not None and slot not in needs_relogin:
                            needs_relogin.append(slot)
                        failed.append({"name":f["name"],
                                       "reason":short_error(e),
                                       "slot":slot})
                        break  # rest of this account will fail too
                    failed.append({"name":f["name"],"reason":short_error(e),
                                   "slot":slot})
                    continue
                if max_file_bytes and len(data)>max_file_bytes:
                    skipped_large.append({"name":f["name"],
                                          "size":len(data),"slot":slot})
                    del data; continue
                digest=sha256_bytes(data)
                key=f"google-drive/{safe_name(g.label)}/{safe_name(f['name'])}"
                # fallback: try destinations in rank order until one
                # stores + checksum/size-verifies; original kept unless
                # a verified copy exists (cleanup stays separately gated)
                dst,verified,errors=put_verified(
                    self.storages, key, data,
                    self.config.overflow_threshold_pct, digest)
                size=len(data); del data
                if dst is None:
                    failed.append({"name":f["name"],
                        "reason":(errors[0] if errors else
                                  "all destinations failed")
                                 + "; Google original kept",
                        "slot":slot}); continue
                self.state.record_google_transfer(g.label,f["id"],f["name"],dst,key,
                                                  size,digest,verified)
                moved.append({"name":f["name"],"key":key,"size":size,
                              "dst":dst.label,"provider":dst.provider,
                              "verified":True,"fallback_errors":errors})
        self.state.log_run("google-drive-transfer",f"{len(moved)} moved")
        return {"moved":moved,"skipped":skipped,"failed":failed,
                "skipped_large":skipped_large,"cap_hit":cap_hit,
                "needs_relogin":needs_relogin,
                "max_file_bytes":max_file_bytes,
                "max_drive_files_per_run":cap,
                "pending_cleanup":len(self.state.google_pending_cleanup())}


    # -- TRANSFER MODE (owner-approved 2026-12-31) -------------------------
    def _dst_for(self, provider, label):
        for st in self.storages:
            if st.label == label and \
                    getattr(st, "provider", None) == provider:
                return st
        for st in self.storages:  # label-only fallback (unique in practice)
            if st.label == label:
                return st
        return None

    def _strict_reverify(self, provider, label, key, sha256, size):
        """Re-verify the destination copy RIGHT BEFORE deleting the
        Google original. Every destination's verify() is strict:
        Blomp/Dropbox download + SHA-256, TeraBox re-list (size match)
        + download + SHA-256. Any doubt/exception -> False -> keep."""
        dst = self._dst_for(provider, label)
        if dst is None or not key or not sha256:
            return False
        try:
            return bool(dst.verify(key, sha256, size))
        except Exception:
            return False

    def transfer_delete_verified(self, gmail_deleters=None, limit=300):
        """Delete Google originals whose destination copy STRICTLY
        re-verifies intact. This is the owner-approved transfer path
        (/transfer command = his explicit approval, 2026-12-31):
        unlike the APPROVE_CLEANUP cleanup paths it may delete when
        the only copy is on TeraBox, but ONLY after the strict
        re-verify above passes. Overflow/rebalance guards and
        verified_ids() are untouched. Failed/skipped/unverified
        items are never in the pending registries, so never deleted.
        gmail_deleters: optional {email_lower: callable(gmail_id)->str}
        for tests; default builds GmailApiReader per Google account."""
        out = {"gmail_deleted": 0, "gmail_trashed": 0, "drive_deleted": 0,
               "kept_unverified": 0, "kept_no_gmail_id": 0,
               "delete_failed": 0, "freed_bytes": 0, "trashed_bytes": 0,
               "pending_remaining": 0, "per_slot": {}}
        def slot_stats(slot):
            return out["per_slot"].setdefault(
                slot, {"gmail_deleted": 0, "gmail_trashed": 0,
                       "drive_deleted": 0, "kept": 0, "freed_bytes": 0})
        # Gmail originals
        deleters = dict(gmail_deleters or {})
        by_safe_email = {}
        for ga in getattr(self.config, "google", []) or []:
            if getattr(ga, "email", ""):
                by_safe_email[safe_name(ga.email)] = ga
        gmail_pending = self.state.gmail_pending_transfer_delete()
        drive_pending = self.state.google_pending_cleanup()
        # cap verify+delete work per batch (TeraBox strict verify
        # downloads each file); the rest continues next batch
        budget = limit
        for row in gmail_pending:
            if budget is not None and budget <= 0:
                out["pending_remaining"] += 1
                continue
            if budget is not None:
                budget -= 1
            key = row.get("key") or ""
            parts = key.split("/")
            ga = by_safe_email.get(parts[1]) if len(parts) > 2 else None
            slot = getattr(ga, "index", None)
            st = slot_stats(slot)
            if not row.get("gmail_id"):
                out["kept_no_gmail_id"] += 1; st["kept"] += 1; continue
            if not self._strict_reverify(row.get("provider"),
                                         row.get("account"), key,
                                         row.get("sha256"),
                                         row.get("size")):
                out["kept_unverified"] += 1; st["kept"] += 1; continue
            email = (getattr(ga, "email", "") or "").lower()
            deleter = deleters.get(email)
            if deleter is None:
                if ga is None or not getattr(ga, "refresh_token", ""):
                    out["kept_no_gmail_id"] += 1; st["kept"] += 1; continue
                deleter = GmailApiReader(ga).delete_message
                deleters[email] = deleter
            try:
                how = deleter(row["gmail_id"])
            except Exception as e:
                traceback.print_exc()
                out["delete_failed"] += 1; st["kept"] += 1
                out.setdefault("first_delete_error", short_error(e))
                continue
            self.state.mark_gmail_cleaned(row["message_id"])
            if how == "trashed":
                out["gmail_trashed"] += 1; st["gmail_trashed"] += 1
                out["trashed_bytes"] += row.get("size") or 0
            else:
                out["gmail_deleted"] += 1; st["gmail_deleted"] += 1
                out["freed_bytes"] += row.get("size") or 0
                st["freed_bytes"] += row.get("size") or 0
        # Drive originals
        by_label = {g.label: g for g in self.google_sources}
        for row in drive_pending:
            if budget is not None and budget <= 0:
                out["pending_remaining"] += 1
                continue
            if budget is not None:
                budget -= 1
            g = by_label.get(row["google_account"])
            slot = getattr(g, "slot", None) if g else None
            st = slot_stats(slot)
            if g is None:
                out["kept_unverified"] += 1; st["kept"] += 1; continue
            if not self._strict_reverify(row.get("dst_provider"),
                                         row.get("dst_account"),
                                         row.get("key"),
                                         row.get("sha256"),
                                         row.get("size")):
                out["kept_unverified"] += 1; st["kept"] += 1; continue
            try:
                g.delete(row["file_id"])
            except Exception as e:
                traceback.print_exc()
                out["delete_failed"] += 1; st["kept"] += 1
                out.setdefault("first_delete_error", short_error(e))
                continue
            self.state.mark_google_cleaned(row["id"])
            out["drive_deleted"] += 1; st["drive_deleted"] += 1
            out["freed_bytes"] += row.get("size") or 0
            st["freed_bytes"] += row.get("size") or 0
        self.state.log_run(
            "transfer-delete",
            f"gmail {out['gmail_deleted']} deleted/"
            f"{out['gmail_trashed']} trashed, drive "
            f"{out['drive_deleted']} deleted, kept "
            f"{out['kept_unverified'] + out['kept_no_gmail_id']}")
        return out

    def run_transfer(self, progress=None, max_batches=6, pause_seconds=45,
                     rate_limit_pause_seconds=150, sleep=None,
                     batch_progress=None):
        """Owner-approved TRANSFER: loop small batches of
        backup -> strict re-verify -> delete Google original, so
        Google space actually frees and new mail can arrive.
        Pauses between batches respect Gmail rate limits (longer
        backoff when a batch hit rateLimitExceeded/429). Capped
        batches per run bounds Render free-instance time/memory;
        dedupe registries make the next /transfer continue safely.
        batch_progress(batch_no, batch_counts, agg_snapshot) is called
        after every batch (heartbeat + Telegram progress); a callback
        failure never aborts the transfer."""
        sleep = sleep or time.sleep
        logger.info("transfer start max_batches=%s", max_batches)
        agg = {"batches": 0, "gmail_new": 0, "gmail_verified": 0,
               "gmail_failed": 0, "drive_moved": 0, "drive_failed": 0,
               "skipped_large": 0, "gmail_deleted": 0, "gmail_trashed": 0,
               "drive_deleted": 0, "kept_unverified": 0,
               "kept_no_gmail_id": 0, "delete_failed": 0,
               "freed_bytes": 0, "trashed_bytes": 0, "cap_hit": False,
               "needs_relogin": [], "first_error": None,
               "first_delete_error": None, "pending_remaining": 0,
               "per_slot": {}}
        for batch in range(1, max_batches + 1):
            backup = self.run_backup(progress=progress)
            try:
                drive = self.transfer_google_drive()
            except Exception as e:
                traceback.print_exc()
                drive = {"moved": [], "failed": [{"reason": short_error(e)}],
                         "skipped_large": [], "cap_hit": False,
                         "needs_relogin": []}
            deleted = self.transfer_delete_verified()
            agg["batches"] = batch
            agg["gmail_new"] += backup.get("new", 0)
            agg["gmail_verified"] += backup.get("verified", 0)
            agg["gmail_failed"] += backup.get("failed", 0)
            agg["drive_moved"] += len(drive.get("moved") or [])
            agg["drive_failed"] += len(drive.get("failed") or [])
            agg["skipped_large"] += len(backup.get("skipped_large") or []) \
                + len(drive.get("skipped_large") or [])
            for k in ("gmail_deleted", "gmail_trashed", "drive_deleted",
                      "kept_unverified", "kept_no_gmail_id",
                      "delete_failed", "freed_bytes", "trashed_bytes"):
                agg[k] += deleted.get(k, 0)
            for slot, st in (deleted.get("per_slot") or {}).items():
                cur = agg["per_slot"].setdefault(
                    slot, {"gmail_deleted": 0, "gmail_trashed": 0,
                           "drive_deleted": 0, "kept": 0,
                           "freed_bytes": 0})
                for k, v in st.items():
                    cur[k] = cur.get(k, 0) + v
            agg["cap_hit"] = bool(backup.get("cap_hit")
                                  or drive.get("cap_hit")
                                  or deleted.get("pending_remaining"))
            for slot in (backup.get("needs_relogin") or []) + \
                    (drive.get("needs_relogin") or []):
                if slot not in agg["needs_relogin"]:
                    agg["needs_relogin"].append(slot)
            if agg["first_error"] is None:
                agg["first_error"] = backup.get("first_error")
            agg["pending_remaining"] = deleted.get(
                "pending_remaining", 0)
            if agg["first_delete_error"] is None:
                agg["first_delete_error"] = deleted.get(
                    "first_delete_error")
            batch_counts = {
                "batch": batch,
                "gmail_new": backup.get("new", 0),
                "gmail_verified": backup.get("verified", 0),
                "gmail_failed": backup.get("failed", 0),
                "drive_moved": len(drive.get("moved") or []),
                "drive_failed": len(drive.get("failed") or []),
                "gmail_deleted": deleted.get("gmail_deleted", 0),
                "gmail_trashed": deleted.get("gmail_trashed", 0),
                "drive_deleted": deleted.get("drive_deleted", 0),
                "kept_unverified": deleted.get("kept_unverified", 0),
                "kept_no_gmail_id": deleted.get("kept_no_gmail_id", 0),
                "delete_failed": deleted.get("delete_failed", 0),
                "freed_bytes": deleted.get("freed_bytes", 0),
                "pending_remaining": deleted.get(
                    "pending_remaining", 0),
                "cap_hit": agg["cap_hit"],
            }
            logger.info(
                "transfer batch %s done copied=%s verified=%s "
                "gmail_deleted=%s gmail_trashed=%s drive_deleted=%s "
                "kept_unverified=%s failed=%s freed_bytes=%s "
                "pending=%s cap_hit=%s",
                batch, batch_counts["gmail_new"]
                + batch_counts["drive_moved"],
                batch_counts["gmail_verified"],
                batch_counts["gmail_deleted"],
                batch_counts["gmail_trashed"],
                batch_counts["drive_deleted"],
                batch_counts["kept_unverified"],
                batch_counts["gmail_failed"]
                + batch_counts["drive_failed"]
                + batch_counts["delete_failed"],
                batch_counts["freed_bytes"],
                batch_counts["pending_remaining"], agg["cap_hit"])
            if batch_progress is not None:
                try:
                    batch_progress(batch, batch_counts, dict(agg))
                except Exception:
                    traceback.print_exc()
            made_progress = (backup.get("new", 0)
                             or len(drive.get("moved") or [])
                             or deleted.get("gmail_deleted", 0)
                             or deleted.get("gmail_trashed", 0)
                             or deleted.get("drive_deleted", 0))
            if not agg["cap_hit"] or not made_progress:
                break
            if batch < max_batches:
                err = str(backup.get("first_error") or "")
                if "rateLimitExceeded" in err or "429" in err:
                    sleep(rate_limit_pause_seconds)
                else:
                    sleep(pause_seconds)
        logger.info(
            "transfer complete batches=%s gmail_new=%s verified=%s "
            "gmail_deleted=%s gmail_trashed=%s drive_deleted=%s "
            "kept_unverified=%s failed=%s freed_bytes=%s cap_hit=%s",
            agg["batches"], agg["gmail_new"], agg["gmail_verified"],
            agg["gmail_deleted"], agg["gmail_trashed"],
            agg["drive_deleted"], agg["kept_unverified"],
            agg["gmail_failed"] + agg["drive_failed"]
            + agg["delete_failed"], agg["freed_bytes"], agg["cap_hit"])
        return agg

    def cleanup_google_originals(self):
        """Delete Google Drive originals ONLY with APPROVE_CLEANUP=1 AND the
        one-time confirmation token, and only for verified transfers."""
        if not self.config.approve_cleanup:
            return {"deleted":0,"refused":True,"reason":"APPROVE_CLEANUP=1 not set"}
        if not os.path.exists(self.config.confirm_token_file):
            return {"deleted":0,"refused":True,"reason":"confirmation token file missing"}
        pending=self.state.google_pending_cleanup()
        if not pending:
            return {"deleted":0,"refused":True,"reason":"no verified Google transfers pending"}
        by_label={g.label:g for g in self.google_sources}
        deleted=0
        for p in pending:
            # Never delete a Google original when its only verified
            # copy is on experimental TeraBox.
            if p.get("dst_provider")=="terabox": continue
            g=by_label.get(p["google_account"])
            if g is None: continue
            g.delete(p["file_id"]); self.state.mark_google_cleaned(p["id"]); deleted+=1
        os.remove(self.config.confirm_token_file)  # one-time token
        return {"deleted":deleted,"refused":False}

    # -- overflow between destinations ---------------------------------------
    def overflow_check(self):
        """When any destination >= threshold, transfer oldest/largest files
        to the account with most free space (below threshold). Source is
        deleted ONLY after destination checksum+size verify. Report-only
        unless OVERFLOW_ENABLED=1."""
        threshold=self.config.overflow_threshold_pct
        enabled=getattr(self.config,"overflow_enabled",False)
        moved=[]; failures=[]; lines=[]; moved_keys=set()
        for src in list(self.storages):
            try: before=src.usage_pct()
            except Exception as e:
                failures.append({"account":src.label,"reason":short_error(e)}); continue
            if before<threshold: continue
            lines.append(f"⚠️ [{src.provider}] {src.label} {before:.1f}% full "
                         f"(threshold {threshold}%)")
            guard=0
            while src.usage_pct()>=threshold and guard<200:
                guard+=1
                objs=[o for o in src.list_objects() if (src.label,o["key"]) not in moved_keys]
                if not objs: break
                objs.sort(key=lambda o:(str(o.get("last_modified","")),-o["size"]))
                obj=objs[0]
                # destinations must themselves be below threshold
                # (no ping-pong); ranked for fallback in try-order
                candidates=[]
                for s in rank_destinations(
                        [x for x in self.storages if x is not src],
                        obj["size"], threshold):
                    try:
                        if s.usage_pct()<threshold: candidates.append(s)
                    except Exception:
                        continue
                if not candidates:
                    lines.append(f"  ❌ No destination below {threshold}% with space for {obj['key']}")
                    break
                dst=candidates[0]
                if not enabled:
                    lines.append(f"  📋 Would move {obj['key']} ({human(obj['size'])}) "
                                 f"-> [{dst.provider}] {dst.label} (report-only, OVERFLOW_ENABLED=0)")
                    break
                try:
                    data=src.get_bytes(obj["key"]); digest=sha256_bytes(data)
                except Exception as e:
                    traceback.print_exc()
                    failures.append({"key":obj["key"],"reason":short_error(e)})
                    lines.append(f"  ❌ Read failed for {obj['key']}; source kept")
                    break
                # fallback across destinations; source deleted ONLY
                # after a checksum+size-verified copy (below)
                dst,verified,errors=put_verified(candidates, obj["key"],
                                                 data, threshold, digest)
                if not verified:
                    for err in errors:
                        failures.append({"key":obj["key"],"reason":err})
                    self.state.record_overflow(src,candidates[0],obj["key"],
                                               obj["size"],digest,False,False,
                                               "all destinations failed; source kept")
                    lines.append(f"  ❌ All destinations failed for {obj['key']}; source kept")
                    break
                if getattr(dst,"experimental",False):
                    # TeraBox is experimental/unverified: keep the source
                    # copy too; deletion never relies on TeraBox alone.
                    self.state.record_overflow(src,dst,obj["key"],obj["size"],
                                               digest,True,False,
                                               "experimental dst; source kept")
                    moved_keys.add((dst.label,obj["key"]))
                    moved.append({"key":obj["key"],"size":obj["size"],"from":src.label,
                                  "to":dst.label,"to_provider":dst.provider,
                                  "verified":True,"source_kept":True})
                    lines.append(f"  🧪 Copied {obj['key']} ({human(obj['size'])}) "
                                 f"[{src.provider}] {src.label} -> [{dst.provider}] {dst.label} "
                                 f"✅ verified (experimental — source kept)")
                    break  # source still over threshold; avoid loop/copying all
                src.delete(obj["key"])
                self.state.record_overflow(src,dst,obj["key"],obj["size"],digest,True,True)
                moved_keys.add((dst.label,obj["key"]))
                moved.append({"key":obj["key"],"size":obj["size"],"from":src.label,
                              "to":dst.label,"to_provider":dst.provider,"verified":True})
                lines.append(f"  🔁 Moved {obj['key']} ({human(obj['size'])}) "
                             f"[{src.provider}] {src.label} -> [{dst.provider}] {dst.label} ✅ verified")
            try:
                lines.append(f"  [{src.provider}] {src.label}: {before:.1f}% -> {src.usage_pct():.1f}% "
                             f"({human(src.free_bytes())} free)")
            except Exception as e:
                lines.append(f"  [{src.provider}] {src.label}: {before:.1f}% -> "
                             f"usage check failed ({short_error(e)})")
        if not lines:
            lines.append("✅ No cloud over overflow threshold.")
        self.state.log_run("overflow",f"{len(moved)} moved, enabled={enabled}")
        return {"enabled":enabled,"moved":moved,"failures":failures,
                "message":"\n".join(lines)}

    # -- verify / transfer / report / cleanup --------------------------------
    def verify_all(self):
        ok=fail=0
        for mid,account,key,digest in self.state.db.execute("SELECT message_id,account,key,sha256 FROM backups"):
            s=next((x for x in self.storages if x.label==account),None)
            try:
                if s and s.verify(key,digest): ok+=1
                else: fail+=1
            except Exception: fail+=1
        return {"ok":ok,"fail":fail}
    def transfer_between(self, src_label, dst_label, key):
        src=next(s for s in self.storages if s.label==src_label)
        dst=next(s for s in self.storages if s.label==dst_label)
        data=src.get_bytes(key); digest=sha256_bytes(data)
        dst.put_bytes(key,data)
        return {"key":key,"size":len(data),"sha256":digest,
                "verified":dst.verify(key,digest,len(data))}
    def rebalance_largest(self):
        if len(self.storages)<2: return None
        src=max(self.storages,key=lambda s:s.usage_pct())
        dst=pick_account([s for s in self.storages if s is not src],
                         0,self.config.overflow_threshold_pct)
        objs=src.list_objects()
        if not objs or dst is None: return None
        biggest=max(objs,key=lambda o:o["size"])
        result=self.transfer_between(src.label,dst.label,biggest["key"])
        if result["verified"] and not getattr(dst,"experimental",False):
            src.delete(biggest["key"])
            self.state.record_overflow(src,dst,biggest["key"],biggest["size"],
                                       result["sha256"],True,True,"rebalance")
        elif result["verified"]:
            # experimental destination: source kept, never TeraBox-only
            self.state.record_overflow(src,dst,biggest["key"],biggest["size"],
                                       result["sha256"],True,False,
                                       "rebalance experimental dst; source kept")
            result["source_kept"]=True
        return result
    def daily_report(self):
        st=self.state.stats(); alerts=self.storage_alerts()
        lines=["📊 Daily Backup Report", self.clouds_report(),
               f"✉️ Emails backed up: {st['emails']} ({human(st['bytes'])}), verified: {st['verified']}",
               f"📤 Google Drive files transferred out (pending cleanup approval): "
               f"{len(self.state.google_pending_cleanup())}"]
        lines += alerts or ["✅ Storage OK, no alerts."]
        return "\n".join(lines)
    def cleanup(self, gmail_index=0, uids=None):
        """Gmail original cleanup: APPROVE_CLEANUP=1 AND token file AND verified."""
        if not self.config.approve_cleanup:
            return {"deleted":0,"refused":True,"reason":"APPROVE_CLEANUP=1 not set"}
        if not os.path.exists(self.config.confirm_token_file):
            return {"deleted":0,"refused":True,"reason":"confirmation token file missing"}
        verified=self.state.verified_ids()
        if not verified:
            return {"deleted":0,"refused":True,"reason":"no verified backups"}
        g=self.config.gmail[gmail_index]
        gb=GmailBackup(g,self.storages,imap_factory=self.gmail_factory)
        result=gb.cleanup_originals(uids or [],approved=True,verified_ids=verified)
        os.remove(self.config.confirm_token_file)
        return result
