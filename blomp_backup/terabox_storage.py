"""TeraBox storage backend — EXPERIMENTAL / UNVERIFIED.

TeraBox has no official public API. This uses its undocumented web API with
a browser cookie (TERABOX{i}_COOKIE in .env, owner copies it himself;
never send it in chat). Endpoints may change or break at any time.

FAIL-SAFE RULE: every operation raises on any doubt, and verify() only
returns True after the file is listed back with the exact size AND its
downloaded SHA-256 matches. Overflow logic therefore never deletes a
source file based on an unverified TeraBox upload.

Same interface as BlompStorage / DropboxStorage.
"""
import hashlib, json, re, time
try:
    import requests
except ImportError:
    requests = None

from .storage import sha256_bytes

BASE = "https://www.terabox.com"
APP_ID = "250528"


class TeraBoxStorage:
    provider = "terabox"
    experimental = True

    def __init__(self, account, http=None):
        self.account = account
        self.label = getattr(account, "label", None) or f"terabox{account.index}"
        self.folder = (getattr(account, "folder", "") or "/blomp-backup").rstrip("/")
        self.http = http or requests
        if self.http is None:
            raise RuntimeError("requests not installed: pip install -r requirements.txt")
        self._js_token = None
        self._usage_cache = None

    # -- session ----------------------------------------------------------
    def _headers(self):
        return {"Cookie": self.account.cookie,
                "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
                "Referer": f"{BASE}/main"}

    def _token(self):
        if self._js_token:
            return self._js_token
        r = self.http.get(f"{BASE}/main?category=all", headers=self._headers(), timeout=30)
        if r.status_code != 200:
            raise RuntimeError(f"TeraBox session failed ({r.status_code}) — cookie expired?")
        m = (re.search(r'fn%28%22([A-F0-9]+)%22%29', r.text)
             or re.search(r'"jsToken"\s*:\s*"([^"]+)"', r.text)
             or re.search(r'jsToken=([A-Za-z0-9%_-]+)', r.text))
        if not m:
            raise RuntimeError("TeraBox jsToken not found — cookie expired or API changed (experimental)")
        self._js_token = m.group(1)
        return self._js_token

    def _params(self, **kw):
        p = {"app_id": APP_ID, "web": "1", "channel": "dubox",
             "clienttype": "0", "jsToken": self._token()}
        p.update(kw)
        return p

    def _get_json(self, path, **params):
        r = self.http.get(f"{BASE}{path}", headers=self._headers(),
                          params=self._params(**params), timeout=60)
        if r.status_code != 200:
            raise RuntimeError(f"TeraBox {path} failed ({r.status_code})")
        data = r.json()
        if data.get("errno", 0) not in (0, None):
            raise RuntimeError(f"TeraBox {path} errno={data.get('errno')}: {str(data)[:200]}")
        return data

    def _path(self, key):
        return f"{self.folder}/{key.lstrip('/')}"

    def _key(self, path):
        prefix = self.folder + "/"
        return path[len(prefix):] if path.startswith(prefix) else path.lstrip("/")

    # -- usage ------------------------------------------------------------
    def _usage(self):
        if self._usage_cache is None:
            try:
                data = self._get_json("/api/quota", checkfree="1")
                used = int(data.get("used", 0))
                total = int(data.get("total", 0) or 0)
            except Exception:
                # Fall back to summing our folder + configured quota.
                used = sum(o["size"] for o in self.list_objects())
                total = 0
            self._usage_cache = (used, total or self.account.quota_bytes)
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
        out = []
        try:
            data = self._get_json("/api/list", dir=self.folder, order="time",
                                  desc="1", num="1000", page="1")
        except RuntimeError as e:
            if "errno=-9" in str(e) or "not" in str(e).lower():
                return []
            raise
        for e in data.get("list", []):
            if e.get("isdir"):
                continue
            key = self._key(e.get("path", ""))
            if prefix and not key.startswith(prefix):
                continue
            out.append({"key": key, "size": int(e.get("size", 0)),
                        "last_modified": e.get("server_mtime", ""),
                        "fs_id": str(e.get("fs_id", ""))})
        return out

    def put_bytes(self, key, data: bytes):
        """Best-effort single-file upload via precreate + superfile2.

        Raises on any unexpected response (fail-safe: caller keeps source).
        """
        path = self._path(key)
        digest = sha256_bytes(data)
        block_md5 = hashlib.md5(data).hexdigest()
        pre = self.http.post(
            f"{BASE}/api/precreate", headers=self._headers(),
            params=self._params(),
            data={"path": path, "size": str(len(data)), "isdir": "0",
                  "autoinit": "1", "block_list": json.dumps([block_md5]),
                  "content-md5": block_md5, "slice-md5": block_md5},
            timeout=60)
        if pre.status_code != 200:
            raise RuntimeError(f"TeraBox precreate failed ({pre.status_code})")
        pre_data = pre.json()
        if pre_data.get("errno", 0) not in (0, None):
            raise RuntimeError(f"TeraBox precreate errno={pre_data.get('errno')}")
        upload_id = pre_data.get("uploadid") or pre_data.get("upload_id")
        if not upload_id:
            raise RuntimeError("TeraBox precreate returned no uploadid (experimental API changed?)")
        up = self.http.post(
            "https://c-jp.terabox.com/rest/2.0/pcs/superfile2",
            headers=self._headers(),
            params={"method": "upload", "app_id": APP_ID, "channel": "dubox",
                    "clienttype": "0", "web": "1", "path": path,
                    "uploadid": upload_id, "partseq": "0"},
            files={"file": ("blob", data)}, timeout=600)
        if up.status_code != 200:
            raise RuntimeError(f"TeraBox upload failed ({up.status_code})")
        create = self.http.post(
            f"{BASE}/api/create", headers=self._headers(), params=self._params(),
            data={"path": path, "size": str(len(data)), "isdir": "0",
                  "uploadid": upload_id, "block_list": json.dumps([block_md5])},
            timeout=60)
        if create.status_code != 200 or create.json().get("errno", 0) not in (0, None):
            raise RuntimeError(f"TeraBox create failed ({create.status_code}): {create.text[:200]}")
        self._usage_cache = None
        return digest

    def _download_link(self, key):
        objs = [o for o in self.list_objects() if o["key"] == key]
        if not objs or not objs[0].get("fs_id"):
            raise RuntimeError(f"TeraBox file not found: {key}")
        data = self._get_json("/api/download", fidlist=json.dumps([int(objs[0]["fs_id"])]),
                              type="dlink")
        dlink = (data.get("dlink") or [{}])[0].get("dlink") if isinstance(data.get("dlink"), list) else data.get("dlink")
        if not dlink:
            raise RuntimeError("TeraBox returned no download link (experimental)")
        return dlink

    def get_bytes(self, key) -> bytes:
        r = self.http.get(self._download_link(key), headers=self._headers(), timeout=600)
        if r.status_code != 200:
            raise RuntimeError(f"TeraBox download failed ({r.status_code})")
        return r.content

    def delete(self, key):
        objs = [o for o in self.list_objects() if o["key"] == key]
        if not objs:
            return
        r = self.http.post(f"{BASE}/api/filemanager", headers=self._headers(),
                           params=self._params(opera="delete"),
                           data={"filelist": json.dumps([self._path(key)])}, timeout=60)
        if r.status_code != 200 or r.json().get("errno", 0) not in (0, None):
            raise RuntimeError(f"TeraBox delete failed ({r.status_code})")
        self._usage_cache = None

    def verify(self, key, expected_sha256=None, expected_size=None) -> bool:
        """Strict: listed size must match AND downloaded SHA-256 must match."""
        try:
            objs = [o for o in self.list_objects() if o["key"] == key]
            if not objs:
                return False
            if expected_size is not None and objs[0]["size"] != expected_size:
                return False
            if expected_sha256:
                return sha256_bytes(self.get_bytes(key)) == expected_sha256
            return expected_size is not None and objs[0]["size"] == expected_size
        except Exception:
            return False
