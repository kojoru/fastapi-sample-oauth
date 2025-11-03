"""
auth.py

Helpers to create and verify HMAC-signed session cookies.

Cookie format:
    <payload_b64>.<signature_hex>

payload is a JSON object: {"sub": "<username>", "exp": <unix_ts>}
"""
import hmac
import hashlib
import json
import base64
import time
import os
from typing import Optional, Dict

# Use environment variable if present; fallback to a demo secret.
SECRET_KEY = os.getenv("SESSION_SECRET", "replace-with-a-secure-random-secret")

# Helpers to base64-url encode/decode without padding
def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")

def _b64decode(data: str) -> bytes:
    # add padding
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)

def create_session_cookie(username: str, max_age_seconds: int = 3600) -> str:
    """
    Create a signed session cookie value for `username`.
    Returns: "<payload_b64>.<signature_hex>"
    """
    exp = int(time.time()) + int(max_age_seconds)
    payload = {"sub": username, "exp": exp}
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    payload_b64 = _b64encode(payload_json)
    signature = hmac.new(SECRET_KEY.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{signature}"

def verify_session_cookie(cookie_value: str) -> Optional[Dict]:
    """
    Verify a cookie value created by create_session_cookie.
    Returns the payload dict if valid and not expired, otherwise None.
    """
    try:
        payload_b64, signature = cookie_value.split(".", 1)
    except ValueError:
        return None

    expected_sig = hmac.new(SECRET_KEY.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
    # Use hmac.compare_digest to prevent timing attacks
    if not hmac.compare_digest(expected_sig, signature):
        return None

    try:
        payload_json = _b64decode(payload_b64)
        payload = json.loads(payload_json)
    except Exception:
        return None

    if "sub" not in payload or "exp" not in payload:
        return None

    if int(payload["exp"]) < int(time.time()):
        return None

    return payload