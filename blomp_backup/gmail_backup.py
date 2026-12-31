import base64, email, imaplib, re
from email import policy
from .storage import sha256_bytes, put_verified, short_error

def safe_name(s): return re.sub(r"[^A-Za-z0-9._-]+","_", s or "file")[:120]

def parse_eml(raw:bytes):
    msg=email.message_from_bytes(raw, policy=policy.default)
    attachments=[]
    for part in msg.iter_attachments() if hasattr(msg,"iter_attachments") else []:
        payload=part.get_payload(decode=True) or b""
        attachments.append({"filename":safe_name(part.get_filename()),"data":payload,"size":len(payload)})
    return {"subject":str(msg.get("Subject","")), "from":str(msg.get("From","")),
            "date":str(msg.get("Date","")), "message_id":str(msg.get("Message-ID","")).strip("<> "),
            "attachments":attachments}

GMAIL_BASE="https://gmail.googleapis.com/gmail/v1/users/me"

class GmailApiReader:
    """Gmail API reader using the multiple-login OAuth token (google_login.py).
    Fetches raw RFC822 .eml via users.messages.get format=raw, so one Google
    login covers Gmail + Drive and no app password is needed."""
    def __init__(self, google_account, http=None):
        self.account=google_account
        if http is None:
            import requests as http
        self.http=http
        self._token=None
    def _headers(self):
        if not self._token:
            from .google_login import refresh_access_token
            self._token=refresh_access_token(self.http,self.account.client_id,
                self.account.client_secret,self.account.refresh_token)
        return {"Authorization":f"Bearer {self._token}"}
    def list_message_ids(self, query=None, limit=None):
        ids=[]; page_token=None
        while True:
            params={"maxResults":"100"}
            if query: params["q"]=query
            if page_token: params["pageToken"]=page_token
            r=self.http.get(f"{GMAIL_BASE}/messages",headers=self._headers(),
                            params=params,timeout=60)
            if r.status_code!=200:
                raise RuntimeError(f"Gmail API list failed ({r.status_code})")
            data=r.json()
            ids+=[m["id"] for m in data.get("messages",[])]
            page_token=data.get("nextPageToken")
            if not page_token or (limit and len(ids)>=limit): break
        return ids[-limit:] if limit else ids
    def fetch_raw(self, message_id):
        r=self.http.get(f"{GMAIL_BASE}/messages/{message_id}",
                        headers=self._headers(),params={"format":"raw"},timeout=120)
        if r.status_code!=200:
            raise RuntimeError(f"Gmail API get failed ({r.status_code})")
        raw=r.json().get("raw","")
        # Gmail returns base64url without padding
        return base64.urlsafe_b64decode(raw+"="*(-len(raw)%4))
    def fetch_all(self, query=None, limit=None):
        return [(mid,self.fetch_raw(mid))
                for mid in self.list_message_ids(query=query,limit=limit)]


class GmailBackup:
    """IMAP backup: raw RFC822 .eml preserved + attachments stored separately."""
    def __init__(self, account, storages, imap_factory=None, large_file_mb=25, overflow_threshold_pct=85,
                 google_account=None, http=None):
        self.account=account; self.storages=storages; self.large_file_mb=large_file_mb
        self.overflow_threshold_pct=overflow_threshold_pct
        self.imap_factory=imap_factory or (lambda: imaplib.IMAP4_SSL("imap.gmail.com"))
        # multiple-login OAuth token preferred over IMAP app password
        self.google_account=google_account if (google_account is not None
            and getattr(google_account,"refresh_token","")) else None
        self.http=http
    def connect(self):
        m=self.imap_factory(); m.login(self.account.email, self.account.app_password); return m
    def fetch_uids(self, mailbox="INBOX", since=None, limit=None):
        if self.google_account is not None:
            query=f"after:{since}" if since else None
            return GmailApiReader(self.google_account,http=self.http).fetch_all(
                query=query,limit=limit)
        m=self.connect(); m.select(mailbox, readonly=True)
        criteria=f'(SINCE "{since}")' if since else "ALL"
        typ,data=m.uid("search",None,criteria)
        uids=data[0].split() if data and data[0] else []
        if limit: uids=uids[-limit:]
        out=[]
        for uid in uids:
            typ,parts=m.uid("fetch",uid,"(RFC822)")
            raw=parts[0][1]
            out.append((uid.decode() if isinstance(uid,bytes) else str(uid), raw))
        m.logout(); return out
    def backup(self, mailbox="INBOX", since=None, limit=None, known_ids=None):
        """known_ids: set of message-ids already backed up (migration/dedupe).
        Each message/attachment tries destinations in rank order with
        fallback (put_verified); one item failing on ALL destinations is
        counted {"failed": True, "error": ...} and the run continues --
        it never aborts the whole backup. Originals are never touched."""
        known_ids=known_ids or set(); results=[]
        for uid,raw in self.fetch_uids(mailbox,since,limit):
            try:
                meta=parse_eml(raw)
            except Exception as e:
                results.append({"message_id":f"uid-{uid}","failed":True,
                                "error":short_error(e)}); continue
            mid=meta["message_id"] or f"uid-{uid}"
            if mid in known_ids:
                results.append({"message_id":mid,"skipped":True}); continue
            digest=sha256_bytes(raw)
            key=f"gmail/{safe_name(self.account.email)}/{safe_name(mid)}.eml"
            target,verified,errors=put_verified(
                self.storages, key, raw, self.overflow_threshold_pct, digest)
            if target is None:
                results.append({"message_id":mid,"key":key,"size":len(raw),
                    "sha256":digest,"failed":True,"verified":False,
                    "error":errors[0] if errors else "all destinations failed",
                    "errors":errors,"attachments":[],
                    "subject":meta["subject"]}); continue
            att_results=[]; att_failed=0
            for att in meta["attachments"]:
                akey=f"gmail/{safe_name(self.account.email)}/attachments/{safe_name(mid)}/{att['filename']}"
                atarget,averified,aerrors=put_verified(
                    self.storages, akey, att["data"],
                    self.overflow_threshold_pct, sha256_bytes(att["data"]))
                if atarget is None: att_failed+=1
                att_results.append({"key":akey,"size":att["size"],
                    "large":att["size"]>=self.large_file_mb*1024*1024,
                    "account":atarget.label if atarget else None,
                    "provider":getattr(atarget,"provider",None) if atarget else None,
                    "verified":bool(averified),
                    "error":(aerrors[0] if aerrors and atarget is None else None)})
            results.append({"message_id":mid,"key":key,"size":len(raw),"sha256":digest,
                "account":target.label,"provider":getattr(target,"provider","blomp"),
                "verified":verified,"attachments":att_results,
                "attachments_failed":att_failed,
                "fallback_errors":errors,
                "subject":meta["subject"]})
        return results
    def restore(self, storage, key):
        """Download .eml bytes back (restore = re-import into Gmail / open in mail app)."""
        return storage.get_bytes(key)
    def cleanup_originals(self, uids, mailbox="INBOX", approved=False, verified_ids=None):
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
