import hashlib, io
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

def pick_account(storages, needed_bytes=0, threshold_pct=None):
    """Automatic cloud selection across ALL destinations (Blomp/Dropbox/
    TeraBox): most free space that fits; accounts below the overflow
    threshold are preferred so a filling cloud is skipped automatically."""
    candidates=[s for s in storages if s.free_bytes()>=needed_bytes]
    if not candidates: return None
    if threshold_pct is not None:
        under=[s for s in candidates if s.usage_pct()<threshold_pct]
        if under: candidates=under
    # Experimental destinations (TeraBox) are last resort within the
    # pool: a verified Blomp/Dropbox copy is preferred for new files.
    solid=[s for s in candidates if not getattr(s,"experimental",False)]
    if solid: candidates=solid
    return max(candidates, key=lambda s: s.free_bytes())

def transfer(src, dst, key, dst_key=None, verify=True):
    """Copy one object between Blomp accounts, checksum-verified."""
    data=src.get_bytes(key); digest=sha256_bytes(data)
    dst.put_bytes(dst_key or key, data)
    ok=dst.verify(dst_key or key, digest) if verify else True
    return {"key":dst_key or key,"size":len(data),"sha256":digest,"verified":ok}

def large_files(storage, threshold_mb=25):
    limit=threshold_mb*1024*1024
    return [o for o in storage.list_objects() if o["size"]>=limit]
