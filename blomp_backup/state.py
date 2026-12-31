import sqlite3, threading, time
class State:
    def __init__(self, path="state.db"):
        self.lock=threading.RLock()
        self.db=sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS backups(message_id TEXT PRIMARY KEY, account TEXT, key TEXT, sha256 TEXT, size INTEGER, verified INTEGER, ts REAL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS runs(kind TEXT, ts REAL, detail TEXT)")
        self.db.execute("""CREATE TABLE IF NOT EXISTS overflow_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, src_provider TEXT, src_account TEXT,
            dst_provider TEXT, dst_account TEXT, key TEXT, size INTEGER, sha256 TEXT,
            verified INTEGER, deleted_source INTEGER, detail TEXT)""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS google_transfers(
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, google_account TEXT, file_id TEXT,
            name TEXT, dst_provider TEXT, dst_account TEXT, key TEXT, size INTEGER,
            sha256 TEXT, verified INTEGER, cleaned INTEGER DEFAULT 0)""")
        # location tracking for files moved between clouds
        cols={r[1] for r in self.db.execute("PRAGMA table_info(backups)")}
        if "location" not in cols:
            self.db.execute("ALTER TABLE backups ADD COLUMN location TEXT DEFAULT 'blomp'")
        # transfer mode: Google original deleted only after destination
        # copy re-verifies; cleaned=1 once that delete succeeded
        if "cleaned" not in cols:
            self.db.execute("ALTER TABLE backups ADD COLUMN cleaned INTEGER DEFAULT 0")
        # Gmail API ids already backed up: lets a capped run skip known
        # mail WITHOUT downloading it again (header Message-ID dedupe
        # alone forced a fetch first). Failed/oversize ids are never
        # recorded here, so they retry on a later run.
        self.db.execute("CREATE TABLE IF NOT EXISTS gmail_api_ids(gmail_id TEXT PRIMARY KEY, message_id TEXT, ts REAL)")
        self.db.commit()
    def known_gmail_ids(self):
        return {row[0] for row in self.db.execute("SELECT gmail_id FROM gmail_api_ids")}
    def record_gmail_id(self, gmail_id, message_id=""):
        if not gmail_id: return
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO gmail_api_ids VALUES(?,?,?)",
                            (str(gmail_id), message_id or "", time.time()))
            self.db.commit()
    def record(self, r):
        # failed items are NOT recorded, so the next run retries them
        if r.get("skipped") or r.get("failed"): return
        self.db.execute("INSERT OR REPLACE INTO backups(message_id,account,key,sha256,size,verified,ts,location) VALUES(?,?,?,?,?,?,?,?)",
            (r["message_id"],r["account"],r["key"],r["sha256"],r["size"],int(r["verified"]),time.time(),
             r.get("provider") or "blomp"))
        self.db.commit()
    def known_ids(self): return {row[0] for row in self.db.execute("SELECT message_id FROM backups")}
    def verified_ids(self):
        # Gmail cleanup gate: a backup whose only copy sits on
        # experimental TeraBox never counts as verified for deletion.
        return {row[0] for row in self.db.execute(
            "SELECT message_id FROM backups WHERE verified=1 "
            "AND COALESCE(location,'blomp')!='terabox'")}
    def log_run(self, kind, detail=""):
        self.db.execute("INSERT INTO runs VALUES(?,?,?)",(kind,time.time(),detail)); self.db.commit()
    def stats(self):
        n,total,ver=self.db.execute("SELECT COUNT(*),COALESCE(SUM(size),0),COALESCE(SUM(verified),0) FROM backups").fetchone()
        return {"emails":n,"bytes":total,"verified":ver}
    def record_overflow(self, src, dst, key, size, sha256, verified, deleted_source, detail=""):
        self.db.execute("""INSERT INTO overflow_log(ts,src_provider,src_account,dst_provider,
            dst_account,key,size,sha256,verified,deleted_source,detail) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (time.time(),getattr(src,"provider","?"),src.label,getattr(dst,"provider","?"),dst.label,
             key,size,sha256,int(verified),int(deleted_source),detail))
        # keep backups registry pointing at the file's current home
        if verified and deleted_source:
            self.db.execute("UPDATE backups SET account=?, location=? WHERE account=? AND key=?",
                            (dst.label,getattr(dst,"provider","?"),src.label,key))
        self.db.commit()
    def overflow_history(self, limit=20):
        rows=self.db.execute("""SELECT ts,src_provider,src_account,dst_provider,dst_account,key,
            size,verified,deleted_source FROM overflow_log ORDER BY id DESC LIMIT ?""",(limit,))
        return [dict(zip(["ts","src_provider","src_account","dst_provider","dst_account",
                           "key","size","verified","deleted_source"],r)) for r in rows]
    def record_google_transfer(self, google_label, file_id, name, dst, key, size, sha256, verified):
        cur=self.db.execute("""INSERT INTO google_transfers(ts,google_account,file_id,name,
            dst_provider,dst_account,key,size,sha256,verified) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (time.time(),google_label,file_id,name,getattr(dst,"provider","?"),dst.label,
             key,size,sha256,int(verified)))
        self.db.commit()
        return cur.lastrowid
    def google_transferred_ids(self, google_label=None):
        if google_label:
            return {r[0] for r in self.db.execute(
                "SELECT file_id FROM google_transfers WHERE verified=1 AND google_account=?",(google_label,))}
        return {r[0] for r in self.db.execute(
            "SELECT file_id FROM google_transfers WHERE verified=1")}
    def google_pending_cleanup(self):
        rows=self.db.execute("""SELECT id,google_account,file_id,name,dst_provider,
            dst_account,key,size,sha256
            FROM google_transfers WHERE verified=1 AND cleaned=0""")
        return [dict(zip(["id","google_account","file_id","name","dst_provider",
                          "dst_account","key","size","sha256"],r))
                for r in rows]
    def gmail_pending_transfer_delete(self):
        """Verified Gmail backups whose Google original still exists.
        Includes TeraBox copies: transfer mode (owner-approved
        2026-12-31) may delete those ONLY after strict re-verify in
        service.transfer_delete_verified. Other cleanup paths keep
        using verified_ids(), which still excludes TeraBox."""
        rows=self.db.execute("""SELECT b.message_id,b.account,b.key,b.sha256,
            b.size,COALESCE(b.location,'blomp'),g.gmail_id
            FROM backups b LEFT JOIN gmail_api_ids g
              ON g.message_id=b.message_id
            WHERE b.verified=1 AND COALESCE(b.cleaned,0)=0""")
        return [dict(zip(["message_id","account","key","sha256","size",
                          "provider","gmail_id"],r)) for r in rows]
    def mark_gmail_cleaned(self, message_id):
        self.db.execute("UPDATE backups SET cleaned=1 WHERE message_id=?",
                        (message_id,))
        self.db.commit()
    def mark_google_cleaned(self, transfer_id):
        self.db.execute("UPDATE google_transfers SET cleaned=1 WHERE id=?",(transfer_id,))
        self.db.commit()
