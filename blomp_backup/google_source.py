"""Google as SOURCE only: Gmail (IMAP, see gmail_backup.py) + Google Drive.

Flow (Stphan's final clarification): when Google storage fills, files/emails
transfer OUT to Blomp / Dropbox / TeraBox so Google space stays empty and new
messages keep arriving. Google Drive is NEVER a backup destination here.

Drive API v3 via requests + OAuth refresh token (GOOGLE{i}_CLIENT_ID /
_CLIENT_SECRET / _REFRESH_TOKEN in .env; owner creates them himself,
secrets never in chat). This module only lists/downloads/reports usage;
deleting Google originals is gated in service.py (verified destination +
APPROVE_CLEANUP + one-time confirmation token).
"""
import time
try:
    import requests
except ImportError:
    requests = None

TOKEN_URL = "https://oauth2.googleapis.com/token"
DRIVE_BASE = "https://www.googleapis.com/drive/v3"
# Google-native docs cannot be downloaded raw; export them instead.
EXPORT_MIME = {
    "application/vnd.google-apps.document": "application/pdf",
    "application/vnd.google-apps.spreadsheet": "application/pdf",
    "application/vnd.google-apps.presentation": "application/pdf",
    "application/vnd.google-apps.drawing": "image/png",
}


class GoogleDriveSource:
    """One Google account's Drive, read/empty-out side only."""

    provider = "google-drive-source"

    def __init__(self, account, http=None):
        self.account = account
        self.label = getattr(account, "label", None) or getattr(account, "email", "") \
            or f"google{account.index}"
        self.http = http or requests
        if self.http is None:
            raise RuntimeError("requests not installed: pip install -r requirements.txt")
        self._token = None
        self._token_exp = 0
        self._usage_cache = None
        # per-file download cap (bytes); service sets it per run.
        # None = no cap (legacy direct use).
        self.max_bytes = None

    @property
    def slot(self):
        return getattr(self.account, "index", None)

    def _access_token(self):
        if self._token and time.time() < self._token_exp - 60:
            return self._token
        r = self.http.post(TOKEN_URL, data={
            "grant_type": "refresh_token",
            "refresh_token": self.account.refresh_token,
            "client_id": self.account.client_id,
            "client_secret": self.account.client_secret,
        }, timeout=30)
        data = r.json()
        if r.status_code != 200 or "access_token" not in data:
            from .google_errors import google_http_error
            raise google_http_error("Google token refresh", r)
        from .google_errors import log_granted_scopes
        log_granted_scopes(self.slot, data.get("scope"))
        self._token = data["access_token"]
        self._token_exp = time.time() + int(data.get("expires_in", 3600))
        return self._token

    def _headers(self):
        return {"Authorization": f"Bearer {self._access_token()}"}

    # -- usage ------------------------------------------------------------
    def _usage(self):
        if self._usage_cache is None:
            r = self.http.get(f"{DRIVE_BASE}/about", headers=self._headers(),
                              params={"fields": "storageQuota,user(emailAddress)"}, timeout=30)
            if r.status_code != 200:
                from .google_errors import google_http_error
                raise google_http_error("Google about", r)
            q = r.json().get("storageQuota", {})
            used = int(q.get("usage", 0))
            limit = int(q.get("limit", 0) or 0) or self.account.quota_bytes
            self._usage_cache = (used, limit)
        return self._usage_cache

    def used_bytes(self):
        return self._usage()[0]

    @property
    def quota_bytes(self):
        return self._usage()[1]

    def free_bytes(self):
        used, quota = self._usage()
        return max(0, quota - used)

    def usage_pct(self):
        used, quota = self._usage()
        return 100 * used / quota if quota else 0

    # -- files ------------------------------------------------------------
    def list_files(self, page_size=1000):
        """All non-trashed files, largest/oldest handling done by caller."""
        out, page_token = [], None
        while True:
            params = {"pageSize": str(page_size), "q": "trashed=false",
                      "fields": "nextPageToken,files(id,name,size,mimeType,modifiedTime,md5Checksum)",
                      "orderBy": "modifiedTime"}
            if page_token:
                params["pageToken"] = page_token
            r = self.http.get(f"{DRIVE_BASE}/files", headers=self._headers(),
                              params=params, timeout=60)
            if r.status_code != 200:
                from .google_errors import google_http_error
                raise google_http_error("Google Drive list", r)
            data = r.json()
            for f in data.get("files", []):
                if f.get("mimeType") == "application/vnd.google-apps.folder":
                    continue
                out.append({"id": f["id"], "name": f.get("name", f["id"]),
                            "size": int(f.get("size", 0) or 0),
                            "mime": f.get("mimeType", ""),
                            "modified": f.get("modifiedTime", ""),
                            "md5": f.get("md5Checksum", "")})
            page_token = data.get("nextPageToken")
            if not page_token:
                break
        return out

    def download(self, file_id, mime="") -> bytes:
        if mime in EXPORT_MIME:
            url = f"{DRIVE_BASE}/files/{file_id}/export"
            params = {"mimeType": EXPORT_MIME[mime]}
        else:
            url = f"{DRIVE_BASE}/files/{file_id}"
            params = {"alt": "media"}
        try:  # stream so the size cap can abort before RAM fills
            r = self.http.get(url, headers=self._headers(), params=params,
                              timeout=600, stream=True)
        except TypeError:  # minimal fake http in tests
            r = self.http.get(url, headers=self._headers(), params=params,
                              timeout=600)
        if r.status_code != 200:
            from .google_errors import google_http_error
            raise google_http_error("Google Drive download", r)
        if self.max_bytes:
            from .google_errors import OversizeError
            declared = 0
            try:
                declared = int((getattr(r, "headers", {}) or {})
                               .get("Content-Length") or 0)
            except Exception:
                declared = 0
            if declared > self.max_bytes:
                raise OversizeError(declared, self.max_bytes)
            if hasattr(r, "iter_content"):
                chunks, total = [], 0
                for chunk in r.iter_content(256 * 1024):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise OversizeError(total, self.max_bytes)
                    chunks.append(chunk)
                return b"".join(chunks)
            if len(r.content) > self.max_bytes:
                raise OversizeError(len(r.content), self.max_bytes)
        return r.content

    def delete(self, file_id):
        """Delete a Google original. ONLY called by service cleanup gate."""
        r = self.http.delete(f"{DRIVE_BASE}/files/{file_id}",
                             headers=self._headers(), timeout=60)
        if r.status_code not in (200, 204):
            from .google_errors import google_http_error
            raise google_http_error("Google Drive delete", r)
        self._usage_cache = None
        return True
