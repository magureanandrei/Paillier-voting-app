"""Password hashing and login tokens, using only the standard library.

Passwords: scrypt with a random salt per password.
Tokens: "member_id:expiry" signed with HMAC-SHA256 (a minimal signed token, like a JWT).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

_N, _R, _P = 2**14, 8, 1
TOKEN_TTL_SECONDS = 8 * 3600


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode(), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


# Verified against when the email is unknown, so that "no such user" and "wrong password"
# take about the same time.
DUMMY_HASH = hash_password("not-a-real-password")


def _sign(payload: str, secret: bytes) -> str:
    return hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()


def make_token(member_id: int, secret: bytes, ttl: int = TOKEN_TTL_SECONDS) -> str:
    payload = f"{member_id}:{int(time.time()) + ttl}"
    raw = f"{payload}:{_sign(payload, secret)}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def verify_token(token: str, secret: bytes) -> int | None:
    """Returns the member id if the token is genuine and not expired, else None."""
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        member_id, expiry, signature = raw.split(":")
        if not hmac.compare_digest(signature, _sign(f"{member_id}:{expiry}", secret)):
            return None
        if int(expiry) < time.time():
            return None
        return int(member_id)
    except (ValueError, TypeError, UnicodeError):
        return None
