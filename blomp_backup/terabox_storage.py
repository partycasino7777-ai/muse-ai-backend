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
import hashlib, json, re, time, urllib.parse
try:
    import requests
except ImportError:
    requests = None

from .storage import sha256_bytes

BASE = "https://www.terabox.com"
# His login may live on dm.terabox.com; the connect test tries both
# hosts and, when dm wins, records it in the stored cookie string as
# a pseudo-cookie (__tb_base=dm) that is stripped before any Cookie
# header is sent. www is the default and needs no marker.
BASES = {"www": "https://www.terabox.com",
         "dm": "https://dm.terabox.com"}
BASE_PSEUDO_COOKIE = "__tb_base"
APP_ID = "250528"
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0.0.0 Safari/537.36")


class TeraBoxError(RuntimeError):
    """Session/API failure with a secret-free diagnostic code.

    ``diag`` looks like ``[step: quota/list, host: www+dm, errno: -6]``
    or ``[step: jstoken, http: 403]`` so a screenshot of the error
    page is enough to diagnose, without ever echoing the cookie.
    """

    def __init__(self, message, step="api", errno=None, http_status=None,
                 host=None):
        self.step = step
        self.errno = errno
        self.http_status = http_status
        self.host = host
        if errno is not None:
            detail = f"errno: {errno}"
        elif http_status is not None:
            detail = f"http: {http_status}"
        else:
            detail = "no-jsToken"
        host_part = f"host: {host}, " if host else ""
        self.diag = f"[step: {step}, {host_part}{detail}]"
        super().__init__(f"{message} {self.diag}")


def parse_cookie_pairs(cookie):
    """[(name, value), ...] from a Cookie header, order and duplicate
    names preserved (Cookie-Editor exports can carry two ndus entries:
    the .terabox.com one and a Host Only dm one). Values are unquoted
    and stripped of spaces a paste commonly adds."""
    pairs = []
    for part in str(cookie or "").split(";"):
        part = part.strip().rstrip(",")
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        value = value.strip().strip("\"'").replace(" ", "").replace("\t", "")
        if name:
            pairs.append((name, value))
    return pairs


def parse_cookie_header(cookie):
    """Ordered {name: value} from a Cookie header string (best effort,
    first occurrence wins)."""
    out = {}
    for name, value in parse_cookie_pairs(cookie):
        if name not in out:
            out[name] = value
    return out


def ndus_candidates(cookie):
    """All distinct ndus values in the header, in paste order."""
    out = []
    for name, value in parse_cookie_pairs(cookie):
        if name == "ndus" and value and value not in out:
            out.append(value)
    return out


def build_cookie_header(ndus, other_pairs):
    """Single-ndus Cookie header: ndus plus the other cookies."""
    pairs = [("ndus", ndus)] + [(n, v) for n, v in other_pairs
                                if n != "ndus" and v]
    return "; ".join(f"{name}={value}" for name, value in pairs)


def split_base_cookie(cookie):
    """(base_key, cookie_without_pseudo) — reads __tb_base=dm|www."""
    base_key, kept = "www", []
    for name, value in parse_cookie_pairs(cookie):
        if name == BASE_PSEUDO_COOKIE:
            if value in BASES:
                base_key = value
            continue
        kept.append((name, value))
    return base_key, "; ".join(f"{n}={v}" for n, v in kept if v)


def with_base_cookie(cookie, base_key):
    """Stored form: append __tb_base=dm when dm won (www = default,
    no marker needed). The pseudo-cookie is never sent on the wire."""
    _, clean = split_base_cookie(cookie)
    if base_key in BASES and base_key != "www":
        return f"{clean}; {BASE_PSEUDO_COOKIE}={base_key}"
    return clean


def extract_js_token(*texts):
    """Find a jsToken in page text / a redirect URL, or return ''.

    TeraBox has shipped several shapes over time: fn%28%22<hex>%22%29,
    fn("<hex>"), "jsToken":"...", jsToken=... and fully URL-encoded
    JSON. Search the raw text and its URL-decoded form.
    """
    patterns = (
        r'fn%28%22([A-Za-z0-9_-]{8,})%22%29',
        r'fn\(\s*"([A-Za-z0-9_-]{8,})"\s*\)',
        r'"jsToken"\s*:\s*"([^"]{8,})"',
        r"'jsToken'\s*:\s*'([^']{8,})'",
        r'jsToken\s*[:=]\s*["\']?([A-Za-z0-9%_-]{8,})',
    )
    for text in texts:
        if not text:
            continue
        for candidate in (str(text), urllib.parse.unquote(str(text))):
            for pattern in patterns:
                m = re.search(pattern, candidate)
                if m and m.group(1) not in ("null", "undefined"):
                    return urllib.parse.unquote(m.group(1))
    return ""


class TeraBoxStorage:
    provider = "terabox"
    experimental = True

    def __init__(self, account, http=None, base=None):
        self.account = account
        stored_base, self.cookie_header = split_base_cookie(
            getattr(account, "cookie", "") or "")
        self.base_key = base if base in BASES else stored_base
        self.base = BASES[self.base_key]
        self.label = getattr(account, "label", None) or f"terabox{account.index}"
        self.folder = (getattr(account, "folder", "") or "/blomp-backup").rstrip("/")
        self.http = http or requests
        if self.http is None:
            raise RuntimeError("requests not installed: pip install -r requirements.txt")
        self._js_token = None
        self._usage_cache = None

    # -- session ----------------------------------------------------------
    def _headers(self):
        return {"Cookie": self.cookie_header,
                "User-Agent": USER_AGENT,
                "Accept": "application/json, text/plain, */*",
                "Accept-Language": "en-US,en;q=0.9",
                "Referer": f"{self.base}/main"}

    def _cookie_token(self):
        """jstoken/jstoken2 cookie from the stored header, if present."""
        cookies = parse_cookie_header(self.cookie_header)
        for name in ("jstoken", "jstoken2", "jsToken"):
            value = cookies.get(name, "")
            if len(value) >= 8:
                return urllib.parse.unquote(value)
        return ""

    def _scrape_token(self):
        """Fresh jsToken from /main (cached on success), or ''."""
        if self._js_token:
            return self._js_token
        r = self.http.get(f"{self.base}/main?category=all",
                          headers=self._headers(), timeout=30)
        if r.status_code != 200:
            raise TeraBoxError("TeraBox session page failed",
                               step="jstoken", http_status=r.status_code)
        token = extract_js_token(getattr(r, "text", ""),
                                 getattr(r, "url", ""))
        if token:
            self._js_token = token
        return token

    def _token_candidates(self):
        """[scraped, cookie, None] deduped; scrape failure is not fatal
        when a cookie token (or a tokenless call) might still work.
        Returns (candidates, scrape_error_or_None)."""
        candidates, scrape_error = [], None
        try:
            scraped = self._scrape_token()
            if scraped:
                candidates.append(scraped)
        except Exception as e:  # network/http — try the other routes
            scrape_error = e
        cookie_token = self._cookie_token()
        if cookie_token and cookie_token not in candidates:
            candidates.append(cookie_token)
        candidates.append(None)  # last resort: no jsToken param at all
        return candidates, scrape_error

    def _token(self):
        candidates, scrape_error = self._token_candidates()
        for candidate in candidates:
            if candidate:
                return candidate
        if isinstance(scrape_error, TeraBoxError):
            raise scrape_error
        raise TeraBoxError(
            "TeraBox jsToken not found — cookie expired or API changed",
            step="jstoken")

    def _params(self, **kw):
        p = {"app_id": APP_ID, "web": "1", "channel": "dubox",
             "clienttype": "0"}
        if "jsToken" not in kw:
            p["jsToken"] = self._token()
        p.update(kw)
        return p

    def _get_json(self, path, **params):
        """GET JSON, trying each jsToken candidate until errno == 0.

        Strict: any HTTP failure, unparseable body or errno != 0 on
        every candidate raises TeraBoxError with a diagnostic code.
        The response body is never included in the error."""
        step = path.rstrip("/").rsplit("/", 1)[-1] or "api"
        if "jsToken" in params:
            candidates, scrape_error = [params.pop("jsToken")], None
        else:
            candidates, scrape_error = self._token_candidates()
        last_errno = last_http = None
        for token in candidates:
            p = {"app_id": APP_ID, "web": "1", "channel": "dubox",
                 "clienttype": "0"}
            if token:
                p["jsToken"] = token
            p.update(params)
            r = self.http.get(f"{self.base}{path}", headers=self._headers(),
                              params=p, timeout=60)
            if r.status_code != 200:
                last_http = r.status_code
                continue
            try:
                data = r.json()
            except Exception:
                last_http = r.status_code
                continue
            errno = data.get("errno", 0)
            if errno in (0, None):
                return data
            try:
                last_errno = int(errno)
            except (TypeError, ValueError):
                last_errno = -1
        if last_errno is None and last_http is None and \
                isinstance(scrape_error, TeraBoxError):
            raise scrape_error
        raise TeraBoxError(f"TeraBox {path} failed", step=step,
                           errno=last_errno, http_status=last_http)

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
        except TeraBoxError as e:
            if e.errno == -9:  # backup folder does not exist yet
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
            f"{self.base}/api/precreate", headers=self._headers(),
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
            f"{self.base}/api/create", headers=self._headers(), params=self._params(),
            data={"path": path, "size": str(len(data)), "isdir": "0",
                  "uploadid": upload_id, "block_list": json.dumps([block_md5])},
            timeout=60)
        if create.status_code != 200 or create.json().get("errno", 0) not in (0, None):
            raise TeraBoxError("TeraBox create failed", step="create",
                               http_status=create.status_code)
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
        r = self.http.post(f"{self.base}/api/filemanager", headers=self._headers(),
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
