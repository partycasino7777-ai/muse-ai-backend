"""Dropbox storage backend (API v2 via requests, OAuth refresh-token flow).

Same interface as BlompStorage: put_bytes/get_bytes/list_objects/delete/
verify/used_bytes/free_bytes/usage_pct, so Gmail backup and overflow logic
can treat Blomp, Dropbox and TeraBox accounts uniformly.

Secrets come only from the environment (see config.py / .env.example):
DROPBOX{i}_APP_KEY, DROPBOX{i}_APP_SECRET, DROPBOX{i}_REFRESH_TOKEN.
"""
import hashlib, json, time
try:
    import requests
except ImportError:  # tests inject a fake http object
    requests = None

from .storage import sha256_bytes

TOKEN_URL = "https://api.dropboxapi.com/oauth2/token"
RPC_BASE = "https://api.dropboxapi.com/2"
CONTENT_BASE = "https://content.dropboxapi.com/2"


class DropboxStorage:
    """One Dropbox account. http injectable for tests (requests-like)."""

    provider = "dropbox"
    # Files larger than this use chunked upload sessions.
    chunk_size = 8 * 1024 * 1024

    def __init__(self, account, http=None):
        self.account = account
        self.label = getattr(account, "label", None) or f"dropbox{account.index}"
        self.folder = (getattr(account, "folder", "") or "/blomp-backup").rstrip("/")
        self.http = http or requests
        if self.http is None:
            raise RuntimeError("requests not installed: pip install -r requirements.txt")
        self._token = None
        self._token_exp = 0
        self._usage_cache = None

    # -- auth -------------------------------------------------------------
    def _access_token(self):
        if self._token and time.time() < self._token_exp - 60:
            return self._token
        r = self.http.post(TOKEN_URL, data={
            "grant_type": "refresh_token",
            "refresh_token": self.account.refresh_token,
            "client_id": self.account.app_key,
            "client_secret": self.account.app_secret,
        }, timeout=30)
        data = r.json()
        if r.status_code != 200 or "access_token" not in data:
            raise RuntimeError(f"Dropbox token refresh failed ({r.status_code}): {data}")
        self._token = data["access_token"]
        self._token_exp = time.time() + int(data.get("expires_in", 14400))
        return self._token

    def _headers(self, content=False):
        h = {"Authorization": f"Bearer {self._access_token()}"}
        h["Content-Type"] = "application/octet-stream" if content else "application/json"
        return h

    def _rpc(self, path, payload=None):
        r = self.http.post(f"{RPC_BASE}/{path}", headers=self._headers(),
                           json=payload or {}, timeout=60)
        if r.status_code != 200:
            raise RuntimeError(f"Dropbox {path} failed ({r.status_code}): {r.text[:300]}")
        return r.json()

    def _path(self, key):
        return f"{self.folder}/{key.lstrip('/')}"

    def _key(self, path):
        prefix = self.folder + "/"
        return path[len(prefix):] if path.startswith(prefix) else path.lstrip("/")

    # -- usage ------------------------------------------------------------
    def _usage(self):
        if self._usage_cache is None:
            data = self._rpc("users/get_space_usage")
            used = int(data.get("used", 0))
            allocated = int((data.get("allocation") or {}).get("allocated", 0) or 0)
            quota = allocated or self.account.quota_bytes
            self._usage_cache = (used, quota)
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
    def list_objects(self, prefix=""):
        out, cursor = [], None
        while True:
            if cursor:
                data = self._rpc("files/list_folder/continue", {"cursor": cursor})
            else:
                try:
                    data = self._rpc("files/list_folder",
                                     {"path": self.folder, "recursive": True})
                except RuntimeError as e:
                    if "not_found" in str(e):
                        return []
                    raise
            for e in data.get("entries", []):
                if e.get(".tag") != "file":
                    continue
                key = self._key(e.get("path_display") or e.get("path_lower", ""))
                if prefix and not key.startswith(prefix):
                    continue
                out.append({"key": key, "size": int(e.get("size", 0)),
                            "last_modified": e.get("server_modified", ""),
                            "content_hash": e.get("content_hash", "")})
            if not data.get("has_more"):
                break
            cursor = data.get("cursor")
        return out

    def put_bytes(self, key, data: bytes):
        path = self._path(key)
        if len(data) <= self.chunk_size:
            r = self.http.post(
                f"{CONTENT_BASE}/files/upload",
                headers={**self._headers(content=True),
                         "Dropbox-API-Arg": json.dumps(
                             {"path": path, "mode": "overwrite",
                              "autorename": False, "mute": True})},
                data=data, timeout=300)
            if r.status_code != 200:
                raise RuntimeError(f"Dropbox upload failed ({r.status_code}): {r.text[:300]}")
        else:
            self._upload_session(path, data)
        self._usage_cache = None
        return sha256_bytes(data)

    def _upload_session(self, path, data: bytes):
        """Chunked upload session for large files."""
        first = data[:self.chunk_size]
        r = self.http.post(f"{CONTENT_BASE}/files/upload_session/start",
                           headers={**self._headers(content=True),
                                    "Dropbox-API-Arg": json.dumps({"close": False})},
                           data=first, timeout=300)
        if r.status_code != 200:
            raise RuntimeError(f"Dropbox upload_session/start failed ({r.status_code}): {r.text[:300]}")
        session_id = r.json()["session_id"]
        offset = len(first)
        while offset < len(data):
            chunk = data[offset:offset + self.chunk_size]
            last = offset + len(chunk) >= len(data)
            if last:
                arg = {"cursor": {"session_id": session_id, "offset": offset},
                       "commit": {"path": path, "mode": "overwrite",
                                  "autorename": False, "mute": True}}
                url = f"{CONTENT_BASE}/files/upload_session/finish"
            else:
                arg = {"cursor": {"session_id": session_id, "offset": offset},
                       "close": False}
                url = f"{CONTENT_BASE}/files/upload_session/append_v2"
            r = self.http.post(url, headers={**self._headers(content=True),
                                             "Dropbox-API-Arg": json.dumps(arg)},
                               data=chunk, timeout=300)
            if r.status_code != 200:
                raise RuntimeError(f"Dropbox upload session failed ({r.status_code}): {r.text[:300]}")
            offset += len(chunk)

    def get_bytes(self, key) -> bytes:
        r = self.http.post(f"{CONTENT_BASE}/files/download",
                           headers={**self._headers(content=True),
                                    "Dropbox-API-Arg": json.dumps({"path": self._path(key)})},
                           timeout=300)
        if r.status_code != 200:
            raise RuntimeError(f"Dropbox download failed ({r.status_code}): {r.text[:300]}")
        return r.content

    def delete(self, key):
        self._rpc("files/delete_v2", {"path": self._path(key)})
        self._usage_cache = None

    def verify(self, key, expected_sha256=None, expected_size=None) -> bool:
        """Checksum verify: metadata size + downloaded SHA-256 when given."""
        try:
            meta = self._rpc("files/get_metadata", {"path": self._path(key)})
        except Exception:
            return False
        if expected_size is not None and int(meta.get("size", -1)) != expected_size:
            return False
        if expected_sha256:
            try:
                return sha256_bytes(self.get_bytes(key)) == expected_sha256
            except Exception:
                return False
        return bool(meta.get("content_hash"))
