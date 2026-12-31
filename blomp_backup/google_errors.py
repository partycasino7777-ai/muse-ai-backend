"""Sanitized Google HTTP error diagnostics.

Live evidence 2026-12-31: /backup logs showed only "Gmail API get
failed (403)" with no reason, so a scope/permission problem was
indistinguishable from quota or a revoked token. Every Gmail/Drive/
OAuth HTTP failure now carries the sanitized response reason (JSON
error.message / errors[].reason / status, or error + error_description
for OAuth), never tokens, emails, cookies or URL query strings.
"""
from .storage import sanitize_error_text


class GoogleApiError(RuntimeError):
    """Google HTTP failure with status + machine-readable error code
    (e.g. "invalid_grant", "insufficientPermissions"). Message is
    already sanitized and safe for Telegram/logs."""

    def __init__(self, message, status=None, error_code=""):
        super().__init__(message)
        self.status = status
        self.error_code = error_code or ""

    @property
    def is_invalid_grant(self):
        return self.error_code == "invalid_grant" or \
            "invalid_grant" in str(self)


class OversizeError(RuntimeError):
    """Payload exceeds the per-file size cap; skip, do not download/
    upload, original stays where it is."""

    def __init__(self, size, cap):
        super().__init__(f"oversize: {size} bytes > cap {cap} bytes")
        self.size = size
        self.cap = cap


def is_invalid_grant(exc):
    if getattr(exc, "is_invalid_grant", False):
        return True
    return "invalid_grant" in str(exc or "")


def _response_json(resp):
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def error_code_of(resp, data=None):
    """Machine-readable code: OAuth error string, or Drive/Gmail
    errors[].reason, or error.status. '' when unknown."""
    data = _response_json(resp) if data is None else data
    err = data.get("error")
    if isinstance(err, str):
        return sanitize_error_text(err, limit=80)
    if isinstance(err, dict):
        for item in err.get("errors") or []:
            if isinstance(item, dict) and item.get("reason"):
                return sanitize_error_text(str(item["reason"]), limit=80)
        if err.get("status"):
            return sanitize_error_text(str(err["status"]), limit=80)
    return ""


def error_reason(resp, data=None):
    """Sanitized human reason from a Google error response body.
    Falls back to the first 200 chars of the body, sanitized."""
    data = _response_json(resp) if data is None else data
    err = data.get("error")
    parts = []
    if isinstance(err, str):
        # OAuth: {"error": "invalid_grant",
        #         "error_description": "Token has been expired..."}
        parts.append(err)
        if data.get("error_description"):
            parts.append(str(data["error_description"]))
    elif isinstance(err, dict):
        # Gmail/Drive: {"error": {"code": 403, "message": "...",
        #   "status": "PERMISSION_DENIED",
        #   "errors": [{"reason": "insufficientPermissions", ...}]}}
        code = error_code_of(resp, data)
        if code:
            parts.append(code)
        if err.get("message"):
            parts.append(str(err["message"]))
        status = err.get("status")
        if status and str(status) not in parts:
            parts.append(f"({status})")
    if parts:
        return sanitize_error_text(": ".join(parts), limit=200)
    text = getattr(resp, "text", "") or ""
    return sanitize_error_text(str(text)[:200], limit=200)


def google_http_error(what, resp):
    """Build a GoogleApiError: '<what> failed (<status>): <reason>'."""
    data = _response_json(resp)
    reason = error_reason(resp, data)
    status = getattr(resp, "status_code", None)
    message = f"{what} failed ({status})"
    if reason:
        message += f": {reason}"
    return GoogleApiError(sanitize_error_text(message, limit=300),
                          status=status,
                          error_code=error_code_of(resp, data))


def log_granted_scopes(slot, scope_field):
    """Log granted OAuth scope NAMES only (never the token), so a 403
    insufficientPermissions can be diagnosed from Render logs."""
    if not scope_field:
        return
    names = []
    for scope in str(scope_field).split():
        # https://www.googleapis.com/auth/gmail.readonly -> gmail.readonly
        names.append(scope.rstrip("/").rsplit("/", 1)[-1])
    print(f"Google token refresh ok slot={slot} "
          f"scopes={' '.join(names)}", flush=True)
