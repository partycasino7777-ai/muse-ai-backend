import hashlib, io, re
try:
    import boto3
    from botocore.config import Config as BotoConfig
except ImportError:  # tests mock client factory
    boto3=None

def sha256_bytes(data:bytes)->str: return hashlib.sha256(data).hexdigest()

def make_client(account, endpoint, region="us-east-1"):
    if boto3 is None: raise RuntimeError("boto3 not installed: pip install -r requirements.txt")
    return boto3.client("s3", endpoint_url=endpoint, region_name=region,
        aws_access_key_id=account.access_key, aws_secret_access_key=account.secret_key,
        config=BotoConfig(s3={"addressing_style":"path"}, signature_version="s3v4"))

class BlompStorage:
    """One Blomp account (S3-compatible). client injectable for tests."""
    provider="blomp"
    def __init__(self, account, endpoint="https://storage.blomp.com", client=None):
        self.account=account; self.bucket=account.bucket; self.label=account.email
        self.client=client or make_client(account, endpoint)
    def ensure_bucket(self):
        try: self.client.head_bucket(Bucket=self.bucket)
        except Exception: self.client.create_bucket(Bucket=self.bucket)
    def put_bytes(self, key, data:bytes):
        self.ensure_bucket()
        self.client.put_object(Bucket=self.bucket, Key=key, Body=data,
            Metadata={"sha256":sha256_bytes(data)})
        return sha256_bytes(data)
    def get_bytes(self, key)->bytes:
        return self.client.get_object(Bucket=self.bucket, Key=key)["Body"].read()
    def list_objects(self, prefix=""):
        out=[]; token=None
        while True:
            kw=dict(Bucket=self.bucket, Prefix=prefix)
            if token: kw["ContinuationToken"]=token
            r=self.client.list_objects_v2(**kw)
            out += [{"key":o["Key"],"size":o["Size"],"last_modified":str(o.get("LastModified",""))} for o in r.get("Contents",[])]
            if not r.get("IsTruncated"): break
            token=r.get("NextContinuationToken")
        return out
    @property
    def quota_bytes(self): return self.account.quota_bytes
    def used_bytes(self): return sum(o["size"] for o in self.list_objects())
    def free_bytes(self): return max(0, self.account.quota_bytes - self.used_bytes())
    def usage_pct(self):
        return 100*self.used_bytes()/self.account.quota_bytes if self.account.quota_bytes else 0
    def verify(self, key, expected_sha256=None, expected_size=None)->bool:
        data=self.get_bytes(key)
        if expected_size is not None and len(data)!=expected_size: return False
        actual=sha256_bytes(data)
        if expected_sha256: return actual==expected_sha256
        head=self.client.head_object(Bucket=self.bucket, Key=key)
        return head.get("Metadata",{}).get("sha256")==actual
    def delete(self, key): self.client.delete_object(Bucket=self.bucket, Key=key)

_EMAIL_RE=re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_QUERY_RE=re.compile(r"(https?://[^\s?'\"]+)\?[^\s'\"]*")
_COOKIE_HDR_RE=re.compile(r"(?i)(cookie\s*:\s*)[^\n]+")
_BEARER_RE=re.compile(r"(?i)(bearer\s+)\S+")
_SECRET_KV_RE=re.compile(
    r"(?i)((?:access_token|refresh_token|id_token|token|cookie|password|"
    r"secret|api[_-]?key|authorization|ndus|csrf\w*|session\w*)\s*[:=]\s*)\S+")
_LONG_TOKEN_RE=re.compile(r"[A-Za-z0-9_\-+/=]{24,}")

def sanitize_error_text(text, limit=200):
    """Redact emails, URL query strings, cookies/tokens/secrets and
    long token-like strings from an error message; truncate."""
    s=str(text or "")
    s=_COOKIE_HDR_RE.sub(r"\1[redacted]", s)
    s=_URL_QUERY_RE.sub(r"\1?[redacted]", s)
    s=_BEARER_RE.sub(r"\1[redacted]", s)
    s=_SECRET_KV_RE.sub(r"\1[redacted]", s)
    s=_EMAIL_RE.sub("[email]", s)
    s=_LONG_TOKEN_RE.sub("[redacted]", s)
    s=" ".join(s.split())
    return s[:limit]

def short_error(exc, limit=200):
    """'TypeName: sanitized message' for Telegram/logs; never leaks
    emails, tokens, cookies or URL query strings."""
    if isinstance(exc, BaseException):
        msg=sanitize_error_text(str(exc), limit=limit)
        return f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__
    return sanitize_error_text(exc, limit=limit)

def rank_destinations(storages, needed_bytes=0, threshold_pct=None):
    """All destinations that fit, in try-order for fallback uploads:
    below-threshold before at/above-threshold, solid (Blomp/Dropbox)
    before experimental (TeraBox), most free space first within each
    tier. A destination whose free/usage check RAISES is skipped, not
    fatal -- one broken cloud must not abort the whole backup."""
    ranked=[]
    for s in storages or []:
        try:
            free=s.free_bytes()
            if free<needed_bytes: continue
            over=False
            if threshold_pct is not None:
                over=s.usage_pct()>=threshold_pct
        except Exception:
            continue
        ranked.append((over, bool(getattr(s,"experimental",False)), -free, s))
    ranked.sort(key=lambda t:(t[0], t[1], t[2]))
    return [s for _over,_exp,_negfree,s in ranked]

def pick_account(storages, needed_bytes=0, threshold_pct=None):
    """Automatic cloud selection across ALL destinations (Blomp/Dropbox/
    TeraBox): most free space that fits; accounts below the overflow
    threshold are preferred so a filling cloud is skipped automatically.
    Experimental destinations (TeraBox) are last resort within the pool:
    a verified Blomp/Dropbox copy is preferred for new files."""
    ranked=rank_destinations(storages, needed_bytes, threshold_pct)
    return ranked[0] if ranked else None

def put_verified(storages, key, data, threshold_pct=None, digest=None):
    """Upload data trying destinations in rank order until one stores
    AND checksum/size-verifies it. Returns (storage, True, errors) on
    success, (None, False, errors) if every destination fails.
    errors = sanitized short summaries, one per failed destination.
    Partial copies on failed destinations are removed best-effort."""
    digest=digest or sha256_bytes(data)
    errors=[]
    ranked=rank_destinations(storages, len(data), threshold_pct)
    if not ranked:
        return None, False, ["no destination cloud has enough free space"]
    for dst in ranked:
        stored=False
        try:
            dst.put_bytes(key, data); stored=True
            if dst.verify(key, digest, len(data)):
                return dst, True, errors
            errors.append(sanitize_error_text(
                f"{getattr(dst,'provider','?')}/{dst.label}: "
                "verify failed (checksum/size mismatch)"))
        except Exception as e:
            errors.append(sanitize_error_text(
                f"{getattr(dst,'provider','?')}/{dst.label}: "
                f"{short_error(e)}"))
        if stored:
            # remove only the unverified copy we just wrote; never
            # delete a pre-existing copy when the upload itself failed
            try: dst.delete(key)
            except Exception: pass
    return None, False, errors

def transfer(src, dst, key, dst_key=None, verify=True):
    """Copy one object between Blomp accounts, checksum-verified."""
    data=src.get_bytes(key); digest=sha256_bytes(data)
    dst.put_bytes(dst_key or key, data)
    ok=dst.verify(dst_key or key, digest) if verify else True
    return {"key":dst_key or key,"size":len(data),"sha256":digest,"verified":ok}

def large_files(storage, threshold_mb=25):
    limit=threshold_mb*1024*1024
    return [o for o in storage.list_objects() if o["size"]>=limit]
