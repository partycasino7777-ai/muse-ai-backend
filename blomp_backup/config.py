import os
from dataclasses import dataclass, field

def load_env_file(path=".env"):
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line=line.strip()
            if line and not line.startswith("#") and "=" in line:
                k,v=line.split("=",1); os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

@dataclass
class BlompAccount:
    index:int; email:str; access_key:str; secret_key:str; quota_gb:float
    @property
    def bucket(self): return self.email.replace("@","-at-").replace("+","-plus-")
    @property
    def quota_bytes(self): return int(self.quota_gb*1024**3)
    @property
    def label(self): return self.email

@dataclass
class GmailAccount:
    index:int; email:str; app_password:str

@dataclass
class GoogleAccount:
    """Google = SOURCE (Gmail + Drive to empty out), never a destination."""
    index:int; email:str; client_id:str; client_secret:str; refresh_token:str; quota_gb:float=15
    @property
    def quota_bytes(self): return int(self.quota_gb*1024**3)
    @property
    def label(self): return self.email or f"google{self.index}"

@dataclass
class DropboxAccount:
    index:int; app_key:str; app_secret:str; refresh_token:str; quota_gb:float=2
    email:str=""; folder:str="/blomp-backup"
    @property
    def quota_bytes(self): return int(self.quota_gb*1024**3)
    @property
    def label(self): return self.email or f"dropbox{self.index}"

@dataclass
class TeraBoxAccount:
    index:int; cookie:str; quota_gb:float=1024
    email:str=""; folder:str="/blomp-backup"
    @property
    def quota_bytes(self): return int(self.quota_gb*1024**3)
    @property
    def label(self): return self.email or f"terabox{self.index}"

@dataclass
class Config:
    blomp:list; gmail:list; tg_token:str; tg_chat:str
    google:list=field(default_factory=list)      # Drive sources
    dropbox:list=field(default_factory=list)     # destinations
    terabox:list=field(default_factory=list)     # destinations (experimental)
    endpoint:str="https://storage.blomp.com"; region:str="us-east-1"
    large_file_mb:float=25; alert_threshold_pct:float=85
    overflow_threshold_pct:float=85; overflow_enabled:bool=False
    terabox_enabled:bool=False
    approve_cleanup:bool=False; backup_hour:int=3; report_hour:int=22
    state_db:str="state.db"; confirm_token_file:str="cleanup-confirm.txt"
    # multiple Google login (google_login.py): one OAuth client for all slots
    google_client_id:str=""; google_client_secret:str=""
    # one Dropbox app for all connect slots (DROPBOX_APP_KEY/SECRET);
    # refresh tokens come from /login/dropbox OAuth (Neon) or env fallback
    dropbox_app_key:str=""; dropbox_app_secret:str=""
    public_base_url:str=""; google_tokens_file:str="tokens.json"
    # Batch caps per backup run (Render free = 512MB RAM; sources can be
    # 100GB+). Registry dedupe makes repeated /backup continue in
    # batches. Env: BACKUP_MAX_MESSAGES_PER_ACCOUNT (100),
    # BACKUP_MAX_DRIVE_FILES_PER_RUN (10), BACKUP_MAX_FILE_MB (50) or
    # BACKUP_MAX_FILE_BYTES. Oversize items are skipped, never deleted.
    backup_max_messages_per_account:int=100
    backup_max_drive_files_per_run:int=10
    backup_max_file_bytes:int=50*1024*1024
    backup_max_list_ids:int=5000  # Gmail ids listed per account/run

def _env_int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(os.getenv(name, "") or default)))
    except Exception:
        return default

def _max_file_bytes():
    raw=os.getenv("BACKUP_MAX_FILE_BYTES","").strip()
    if raw:
        try: return max(1024*1024, min(2*1024**3, int(raw)))
        except Exception: pass
    try:
        mb=float(os.getenv("BACKUP_MAX_FILE_MB","") or 50)
    except Exception:
        mb=50
    return int(max(1, min(2048, mb))*1024*1024)

def load_config(env_file=".env"):
    load_env_file(env_file)
    blomp=[]
    for i in range(1,11):
        email=os.getenv(f"BLOMP{i}_EMAIL","").strip()
        if email:
            blomp.append(BlompAccount(i,email,os.getenv(f"BLOMP{i}_ACCESS_KEY",""),os.getenv(f"BLOMP{i}_SECRET_KEY",""),float(os.getenv(f"BLOMP{i}_QUOTA_GB","20") or 20)))
    gmail=[]
    for i in range(1,11):
        email=os.getenv(f"GMAIL{i}_EMAIL","").strip()
        if email:
            gmail.append(GmailAccount(i,email,os.getenv(f"GMAIL{i}_APP_PASSWORD","")))
    # Google accounts: login token store first (one login link per slot,
    # see google_login.py), GOOGLE{i}_* env as fallback per slot.
    shared_cid=os.getenv("GOOGLE_CLIENT_ID","").strip()
    shared_secret=os.getenv("GOOGLE_CLIENT_SECRET","")
    tokens_file=os.getenv("GOOGLE_TOKENS_FILE","tokens.json")
    stored={}
    if os.path.exists(tokens_file):
        try:
            from .google_login import TokenStore
            stored={a["slot"]:a for a in TokenStore(tokens_file).list_accounts()
                    if a.get("refresh_token")}
        except Exception:
            stored={}
    google=[]
    for i in range(1,51):
        if i in stored:
            google.append(GoogleAccount(i,stored[i].get("email",""),
                shared_cid or os.getenv(f"GOOGLE{i}_CLIENT_ID","").strip(),
                shared_secret or os.getenv(f"GOOGLE{i}_CLIENT_SECRET",""),
                stored[i]["refresh_token"],
                float(os.getenv(f"GOOGLE{i}_QUOTA_GB","15") or 15)))
            continue
        cid=os.getenv(f"GOOGLE{i}_CLIENT_ID","").strip() or shared_cid
        if os.getenv(f"GOOGLE{i}_REFRESH_TOKEN","").strip():
            google.append(GoogleAccount(i,os.getenv(f"GOOGLE{i}_EMAIL","").strip(),cid,
                os.getenv(f"GOOGLE{i}_CLIENT_SECRET","") or shared_secret,
                os.getenv(f"GOOGLE{i}_REFRESH_TOKEN",""),
                float(os.getenv(f"GOOGLE{i}_QUOTA_GB","15") or 15)))
    dropbox=[]
    shared_dbx_key=os.getenv("DROPBOX_APP_KEY","").strip()
    shared_dbx_secret=os.getenv("DROPBOX_APP_SECRET","")
    for i in range(1,11):
        # env account only when a refresh token is actually present;
        # app key alone must not create a broken destination (OAuth-
        # connected accounts are injected from the Neon token store)
        if os.getenv(f"DROPBOX{i}_REFRESH_TOKEN","").strip():
            dropbox.append(DropboxAccount(i,os.getenv(f"DROPBOX{i}_APP_KEY","").strip() or shared_dbx_key,
                os.getenv(f"DROPBOX{i}_APP_SECRET","") or shared_dbx_secret,os.getenv(f"DROPBOX{i}_REFRESH_TOKEN",""),
                float(os.getenv(f"DROPBOX{i}_QUOTA_GB","2") or 2),
                email=os.getenv(f"DROPBOX{i}_EMAIL","").strip(),
                folder=os.getenv(f"DROPBOX{i}_FOLDER","/blomp-backup") or "/blomp-backup"))
    terabox=[]
    for i in range(1,11):
        if os.getenv(f"TERABOX{i}_COOKIE","").strip():
            terabox.append(TeraBoxAccount(i,os.getenv(f"TERABOX{i}_COOKIE",""),
                float(os.getenv(f"TERABOX{i}_QUOTA_GB","1024") or 1024),
                email=os.getenv(f"TERABOX{i}_EMAIL","").strip(),
                folder=os.getenv(f"TERABOX{i}_FOLDER","/blomp-backup") or "/blomp-backup"))
    return Config(blomp=blomp,gmail=gmail,google=google,dropbox=dropbox,terabox=terabox,
        tg_token=os.getenv("TG_TOKEN",""),tg_chat=os.getenv("TG_CHAT",""),
        endpoint=os.getenv("BLOMP_ENDPOINT","https://storage.blomp.com"),
        large_file_mb=float(os.getenv("LARGE_FILE_MB","25")),
        alert_threshold_pct=float(os.getenv("ALERT_THRESHOLD_PCT","85")),
        overflow_threshold_pct=float(os.getenv("OVERFLOW_THRESHOLD_PCT","85")),
        overflow_enabled=os.getenv("OVERFLOW_ENABLED","0")=="1",
        terabox_enabled=os.getenv("TERABOX_ENABLED","0")=="1",
        approve_cleanup=os.getenv("APPROVE_CLEANUP","0")=="1",
        backup_hour=int(os.getenv("BACKUP_HOUR","3")),report_hour=int(os.getenv("REPORT_HOUR","22")),
        state_db=os.getenv("STATE_DB","state.db"),
        confirm_token_file=os.getenv("CLEANUP_CONFIRM_FILE","cleanup-confirm.txt"),
        google_client_id=shared_cid, google_client_secret=shared_secret,
        dropbox_app_key=shared_dbx_key, dropbox_app_secret=shared_dbx_secret,
        public_base_url=os.getenv("PUBLIC_BASE_URL","").rstrip("/"),
        google_tokens_file=tokens_file,
        backup_max_messages_per_account=_env_int(
            "BACKUP_MAX_MESSAGES_PER_ACCOUNT",100,1,10000),
        backup_max_drive_files_per_run=_env_int(
            "BACKUP_MAX_DRIVE_FILES_PER_RUN",10,1,10000),
        backup_max_file_bytes=_max_file_bytes(),
        backup_max_list_ids=_env_int("BACKUP_MAX_LIST_IDS",5000,100,100000))
