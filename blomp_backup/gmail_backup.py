import base64, email, imaplib, re
from email import policy
from .storage import sha256_bytes, put_verified, short_error
from .google_errors import google_http_error, is_invalid_grant

# Abort one account after this many consecutive fetch failures (e.g.
# every get 403 insufficientPermissions): bounds quota/log spam while
# other accounts continue. Results gathered so far are kept.
MAX_CONSECUTIVE_FETCH_FAILURES = 10
DEFAULT_MAX_MESSAGES = 100
DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_LIST_IDS = 5000


def safe_name(s): return re.sub(r"[^A-Za-z0-9._-]+", "_", s or "file")[:120]


def parse_eml(raw: bytes):
    msg = email.message_from_bytes(raw, policy=policy.default)
    attachments = []
    for part in msg.iter_attachments() if hasattr(msg, "iter_attachments") else []:
        payload = part.get_payload(decode=True) or b""
        attachments.append({"filename": safe_name(part.get_filename()),
                            "data": payload, "size": len(payload)})
    return {"subject": str(msg.get("Subject", "")), "from": str(msg.get("From", "")),
            "date": str(msg.get("Date", "")),
            "message_id": str(msg.get("Message-ID", "")).strip("<> "),
            "attachments": attachments}


GMAIL_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"


class GmailApiReader:
    """Gmail API reader using the multiple-login OAuth token (google_login.py).
    Fetches raw RFC822 .eml via users.messages.get format=raw, so one Google
    login covers Gmail + Drive and no app password is needed. Errors carry
    the sanitized Google reason (e.g. 403 insufficientPermissions)."""

    def __init__(self, google_account, http=None):
        self.account = google_account
        if http is None:
            import requests as http
        self.http = http
        self._token = None

    @property
    def slot(self):
        return getattr(self.account, "index", None)

    def _headers(self):
        if not self._token:
            from .google_login import refresh_access_token
            self._token = refresh_access_token(
                self.http, self.account.client_id,
                self.account.client_secret, self.account.refresh_token,
                slot=self.slot)
        return {"Authorization": f"Bearer {self._token}"}

    def list_message_ids(self, query=None, limit=None):
        """Message ids, newest first. limit caps how many ids are
        listed (ids only, no bodies downloaded)."""
        ids = []
        page_token = None
        while True:
            params = {"maxResults": "100"}
            if query:
                params["q"] = query
            if page_token:
                params["pageToken"] = page_token
            r = self.http.get(f"{GMAIL_BASE}/messages",
                              headers=self._headers(),
                              params=params, timeout=60)
            if r.status_code != 200:
                raise google_http_error("Gmail API list", r)
            data = r.json()
            ids += [m["id"] for m in data.get("messages", [])]
            page_token = data.get("nextPageToken")
            if not page_token or (limit and len(ids) >= limit):
                break
        return ids[:limit] if limit else ids

    def fetch_meta(self, message_id):
        """sizeEstimate + Subject WITHOUT downloading the body, so the
        per-file size cap is enforced before any large download."""
        r = self.http.get(
            f"{GMAIL_BASE}/messages/{message_id}",
            headers=self._headers(),
            params=[("format", "metadata"),
                    ("metadataHeaders", "Subject")], timeout=60)
        if r.status_code != 200:
            raise google_http_error("Gmail API get", r)
        data = r.json()
        headers = {h.get("name", "").lower(): h.get("value", "")
                   for h in (data.get("payload") or {}).get("headers") or []}
        return {"size_estimate": int(data.get("sizeEstimate") or 0),
                "subject": headers.get("subject", "")}

    def fetch_raw(self, message_id):
        r = self.http.get(f"{GMAIL_BASE}/messages/{message_id}",
                          headers=self._headers(),
                          params={"format": "raw"}, timeout=120)
        if r.status_code != 200:
            raise google_http_error("Gmail API get", r)
        raw = r.json().get("raw", "")
        # Gmail returns base64url without padding
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))

    def delete_message(self, gmail_id):
        """Delete ONE Gmail original. Permanent delete needs the full
        mail scope (https://mail.google.com/); tokens granted only
        gmail.modify get 403 there, so fall back to trash (modify
        scope allows it; space frees when trash empties). Returns
        "deleted" or "trashed"; raises on any other failure so the
        caller never claims a delete that did not happen."""
        r = self.http.delete(f"{GMAIL_BASE}/messages/{gmail_id}",
                             headers=self._headers(), timeout=60)
        if r.status_code in (200, 204):
            return "deleted"
        if r.status_code == 404:  # already gone: goal state reached
            return "deleted"
        if r.status_code in (401, 403):
            r2 = self.http.post(
                f"{GMAIL_BASE}/messages/{gmail_id}/trash",
                headers=self._headers(), timeout=60)
            if r2.status_code in (200, 204):
                return "trashed"
            if r2.status_code == 404:
                return "deleted"
            raise google_http_error("Gmail API trash", r2)
        raise google_http_error("Gmail API delete", r)

    def fetch_all(self, query=None, limit=None):
        return [(mid, self.fetch_raw(mid))
                for mid in self.list_message_ids(query=query, limit=limit)]


class GmailBackup:
    """Gmail backup: raw RFC822 .eml preserved + attachments separately.

    Batch caps (per run): at most max_messages messages fetched/
    processed per account and max_file_bytes per mail/file; oversize
    items are recorded skipped_large and NOT downloaded/uploaded.
    Known Gmail API ids are skipped before fetching, so repeated runs
    continue in batches. Originals are never touched here."""

    def __init__(self, account, storages, imap_factory=None, large_file_mb=25,
                 overflow_threshold_pct=85, google_account=None, http=None,
                 max_messages=DEFAULT_MAX_MESSAGES,
                 max_file_bytes=DEFAULT_MAX_FILE_BYTES,
                 max_list_ids=DEFAULT_MAX_LIST_IDS, slot=None):
        self.account = account
        self.storages = storages
        self.large_file_mb = large_file_mb
        self.overflow_threshold_pct = overflow_threshold_pct
        self.imap_factory = imap_factory or (
            lambda: imaplib.IMAP4_SSL("imap.gmail.com"))
        # multiple-login OAuth token preferred over IMAP app password
        self.google_account = google_account if (
            google_account is not None
            and getattr(google_account, "refresh_token", "")) else None
        self.http = http
        self.max_messages = max_messages
        self.max_file_bytes = max_file_bytes
        self.max_list_ids = max_list_ids
        self.slot = slot if slot is not None else getattr(
            google_account, "index", getattr(account, "index", None))
        self.last_stats = {}
        self._partial_results = []

    def connect(self):
        m = self.imap_factory()
        m.login(self.account.email, self.account.app_password)
        return m

    def fetch_uids(self, mailbox="INBOX", since=None, limit=None):
        """Legacy/IMAP iterator of (uid, raw) or (uid, None, size) for
        oversize mail (size checked via RFC822.SIZE before download).
        Streams one message at a time; never loads the whole mailbox."""
        if self.google_account is not None:
            query = f"after:{since}" if since else None
            return GmailApiReader(self.google_account,
                                  http=self.http).fetch_all(
                                      query=query, limit=limit)
        return self._imap_iter(mailbox, since)

    def _imap_iter(self, mailbox="INBOX", since=None):
        m = self.connect()
        m.select(mailbox, readonly=True)
        criteria = f'(SINCE "{since}")' if since else "ALL"
        typ, data = m.uid("search", None, criteria)
        uids = data[0].split() if data and data[0] else []
        try:
            for uid in uids:
                uid_s = uid.decode() if isinstance(uid, bytes) else str(uid)
                size = 0
                try:  # size BEFORE downloading the body
                    typ, parts = m.uid("fetch", uid, "(RFC822.SIZE)")
                    match = re.search(rb"RFC822\.SIZE (\d+)",
                                      str(parts).encode())
                    size = int(match.group(1)) if match else 0
                except Exception:
                    size = 0
                if size and self.max_file_bytes and \
                        size > self.max_file_bytes:
                    yield (uid_s, None, size)
                    continue
                typ, parts = m.uid("fetch", uid, "(RFC822)")
                yield (uid_s, parts[0][1], size or len(parts[0][1]))
        finally:
            try:
                m.logout()
            except Exception:
                pass

    # -- shared store step -------------------------------------------------
    def _store_message(self, uid, raw, known_ids, gmail_id=None):
        try:
            meta = parse_eml(raw)
        except Exception as e:
            return {"message_id": f"uid-{uid}", "gmail_id": gmail_id,
                    "failed": True, "error": short_error(e)}
        mid = meta["message_id"] or f"uid-{uid}"
        if mid in known_ids:
            return {"message_id": mid, "gmail_id": gmail_id, "skipped": True}
        digest = sha256_bytes(raw)
        key = f"gmail/{safe_name(self.account.email)}/{safe_name(mid)}.eml"
        target, verified, errors = put_verified(
            self.storages, key, raw, self.overflow_threshold_pct, digest)
        if target is None:
            return {"message_id": mid, "gmail_id": gmail_id, "key": key,
                    "size": len(raw), "sha256": digest, "failed": True,
                    "verified": False,
                    "error": errors[0] if errors else "all destinations failed",
                    "errors": errors, "attachments": [],
                    "subject": meta["subject"]}
        att_results = []
        att_failed = 0
        for att in meta["attachments"]:
            akey = (f"gmail/{safe_name(self.account.email)}/attachments/"
                    f"{safe_name(mid)}/{att['filename']}")
            if self.max_file_bytes and att["size"] > self.max_file_bytes:
                att_results.append({
                    "key": akey, "size": att["size"], "large": True,
                    "skipped_large": True, "account": None,
                    "provider": None, "verified": False,
                    "error": "oversize attachment skipped (cap "
                             f"{self.max_file_bytes} bytes)"})
                continue
            atarget, averified, aerrors = put_verified(
                self.storages, akey, att["data"],
                self.overflow_threshold_pct, sha256_bytes(att["data"]))
            if atarget is None:
                att_failed += 1
            att_results.append({
                "key": akey, "size": att["size"],
                "large": att["size"] >= self.large_file_mb * 1024 * 1024,
                "account": atarget.label if atarget else None,
                "provider": getattr(atarget, "provider", None)
                if atarget else None,
                "verified": bool(averified),
                "error": (aerrors[0] if aerrors and atarget is None
                          else None)})
        return {"message_id": mid, "gmail_id": gmail_id, "key": key,
                "size": len(raw), "sha256": digest,
                "account": target.label,
                "provider": getattr(target, "provider", "blomp"),
                "verified": verified, "attachments": att_results,
                "attachments_failed": att_failed,
                "fallback_errors": errors, "subject": meta["subject"]}

    def _finish_stats(self, results, **extra):
        stats = {"slot": self.slot,
                 "new": sum(1 for r in results
                            if not r.get("skipped")
                            and not r.get("failed")
                            and not r.get("skipped_large")),
                 "failed": sum(1 for r in results if r.get("failed")),
                 "skipped": sum(1 for r in results if r.get("skipped")),
                 "skipped_large": sum(1 for r in results
                                      if r.get("skipped_large")),
                 "cap_hit": False, "remaining": 0,
                 "needs_relogin": False, "account_error": None}
        stats.update(extra)
        self.last_stats = stats
        return stats

    def backup(self, mailbox="INBOX", since=None, limit=None,
               known_ids=None, known_gmail_ids=None):
        """known_ids: header Message-IDs already backed up;
        known_gmail_ids: Gmail API ids already backed up (skipped
        before fetching). Each message/attachment tries destinations
        in rank order with fallback (put_verified); one item failing
        is counted and the run continues. invalid_grant aborts THIS
        account (needs re-login) and is re-raised for the caller to
        flag; other accounts are unaffected. Originals never touched.
        Per-run stats land in self.last_stats."""
        known_ids = known_ids or set()
        known_gmail_ids = known_gmail_ids or set()
        cap = self.max_messages if limit is None else limit
        if self.google_account is not None:
            return self._backup_api(since, cap, known_ids, known_gmail_ids)
        return self._backup_legacy(mailbox, since, cap, known_ids)

    def _backup_api(self, since, cap, known_ids, known_gmail_ids):
        reader = GmailApiReader(self.google_account, http=self.http)
        query = f"after:{since}" if since else None
        try:
            ids = reader.list_message_ids(query=query,
                                          limit=self.max_list_ids)
        except Exception as e:
            self._finish_stats([], needs_relogin=is_invalid_grant(e),
                               account_error=short_error(e))
            raise
        results = []
        processed = 0
        skipped_known = 0
        consecutive_failures = 0
        cap_hit = False
        account_error = None
        for pos, gid in enumerate(ids):
            if gid in known_gmail_ids:
                skipped_known += 1
                continue
            if cap is not None and processed >= cap:
                cap_hit = True
                break
            processed += 1
            try:
                meta = reader.fetch_meta(gid)
                size_est = meta["size_estimate"]
                if self.max_file_bytes and size_est > self.max_file_bytes:
                    results.append({
                        "message_id": f"gmail-{gid}", "gmail_id": gid,
                        "name": meta["subject"] or gid, "size": size_est,
                        "skipped_large": True, "verified": False})
                    consecutive_failures = 0
                    continue
                raw = reader.fetch_raw(gid)
            except Exception as e:
                if is_invalid_grant(e):
                    self._partial_results = results
                    self._finish_stats(
                        results, total_ids=len(ids), processed=processed,
                        skipped_known=skipped_known, cap_hit=cap_hit,
                        needs_relogin=True, account_error=short_error(e))
                    raise
                results.append({"message_id": f"gmail-{gid}",
                                "gmail_id": gid, "failed": True,
                                "error": short_error(e)})
                consecutive_failures += 1
                if consecutive_failures >= MAX_CONSECUTIVE_FETCH_FAILURES:
                    account_error = short_error(e)
                    cap_hit = pos + 1 < len(ids)
                    break
                continue
            consecutive_failures = 0
            if self.max_file_bytes and len(raw) > self.max_file_bytes:
                results.append({
                    "message_id": f"gmail-{gid}", "gmail_id": gid,
                    "name": meta["subject"] or gid, "size": len(raw),
                    "skipped_large": True, "verified": False})
                continue
            results.append(self._store_message(gid, raw, known_ids,
                                               gmail_id=gid))
            del raw  # one message in memory at a time
        remaining = 0
        if cap_hit:
            remaining = sum(1 for gid in ids
                            if gid not in known_gmail_ids) - processed
            remaining = max(0, remaining)
        # listing window truncated => more mail may exist beyond it
        list_truncated = bool(self.max_list_ids
                              and len(ids) >= self.max_list_ids)
        self._finish_stats(results, total_ids=len(ids),
                           processed=processed,
                           skipped_known=skipped_known,
                           cap_hit=cap_hit or list_truncated,
                           remaining=remaining,
                           list_truncated=list_truncated,
                           account_error=account_error)
        return results

    def _backup_legacy(self, mailbox, since, cap, known_ids):
        results = []
        processed = 0
        cap_hit = False
        iterator = iter(self.fetch_uids(mailbox, since, None))
        for item in iterator:
            uid, raw = item[0], item[1]
            size = item[2] if len(item) > 2 else (len(raw) if raw else 0)
            if cap is not None and processed >= cap:
                cap_hit = True
                break
            processed += 1
            if raw is None or (self.max_file_bytes
                               and size > self.max_file_bytes):
                results.append({"message_id": f"uid-{uid}",
                                "name": f"uid-{uid}", "size": size,
                                "skipped_large": True, "verified": False})
                continue
            results.append(self._store_message(uid, raw, known_ids))
        self._finish_stats(results, processed=processed, cap_hit=cap_hit)
        return results

    def restore(self, storage, key):
        """Download .eml bytes back (restore = re-import into Gmail / open in mail app)."""
        return storage.get_bytes(key)

    def cleanup_originals(self, uids, mailbox="INBOX", approved=False,
                          verified_ids=None):
        """Delete originals ONLY with explicit approval + verified backup. Default: refuse."""
        if not approved:
            return {"deleted":0,"refused":True,"reason":"APPROVE_CLEANUP not enabled"}
        if not verified_ids:
            return {"deleted":0,"refused":True,"reason":"no verified backup ids"}
        m=self.connect(); m.select(mailbox)
        deleted=0
        for uid in uids:
            m.uid("store",uid,"+FLAGS","(\\Deleted)"); deleted+=1
        m.expunge(); m.logout()
        return {"deleted":deleted,"refused":False}
