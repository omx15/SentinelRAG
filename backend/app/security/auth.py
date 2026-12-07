"""JWT bearer authentication and role checks."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import settings

_bearer = HTTPBearer(auto_error=False, scheme_name="JWT Bearer")
_ALLOWED_ROLES = frozenset({"admin", "ingestor", "analyst", "viewer"})
_SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")
_MAX_TOKEN_LENGTH = 8192


@dataclass(frozen=True, slots=True)
class Principal:
    subject: str
    tenant_id: str
    roles: frozenset[str]


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _decode_json_segment(segment: str) -> dict:
    if not segment or not _SEGMENT.fullmatch(segment):
        raise ValueError("invalid JWT segment")
    padded = segment + "=" * (-len(segment) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    value = json.loads(decoded)
    if not isinstance(value, dict):
        raise ValueError("JWT JSON value must be an object")
    return value


def _verify_token(token: str, secret: str) -> Principal:
    if len(token) > _MAX_TOKEN_LENGTH:
        raise ValueError("token too large")
    pieces = token.split(".")
    if len(pieces) != 3:
        raise ValueError("invalid JWT structure")

    header = _decode_json_segment(pieces[0])
    if header.get("alg") != "HS256" or header.get("typ", "JWT") != "JWT" or "crit" in header:
        raise ValueError("unsupported JWT header")

    supplied_signature = base64.urlsafe_b64decode(
        (pieces[2] + "=" * (-len(pieces[2]) % 4)).encode("ascii")
    )
    signed_data = f"{pieces[0]}.{pieces[1]}".encode("ascii")
    expected_signature = hmac.new(secret.encode("utf-8"), signed_data, hashlib.sha256).digest()
    if not hmac.compare_digest(supplied_signature, expected_signature):
        raise ValueError("invalid signature")

    claims = _decode_json_segment(pieces[1])
    now = int(time.time())
    if claims.get("iss") != settings.jwt_issuer:
        raise ValueError("invalid issuer")
    audience = claims.get("aud")
    if settings.jwt_audience not in (audience if isinstance(audience, list) else [audience]):
        raise ValueError("invalid audience")

    issued_at, expires_at = claims.get("iat"), claims.get("exp")
    if type(issued_at) is not int or type(expires_at) is not int:
        raise ValueError("invalid token timestamps")
    not_before = claims.get("nbf")
    if not_before is not None and (type(not_before) is not int or not_before > now + 60):
        raise ValueError("token not yet valid")
    if issued_at > now + 60 or expires_at <= now or expires_at <= issued_at:
        raise ValueError("expired or not-yet-valid token")

    subject, tenant_id = claims.get("sub"), claims.get("tenant_id")
    roles = claims.get("roles")
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 256:
        raise ValueError("invalid subject")
    if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 256:
        raise ValueError("invalid tenant")
    if not isinstance(roles, list) or not roles or len(roles) > len(_ALLOWED_ROLES):
        raise ValueError("invalid roles")
    if any(not isinstance(role, str) or role not in _ALLOWED_ROLES for role in roles):
        raise ValueError("unknown role")

    return Principal(subject=subject, tenant_id=tenant_id, roles=frozenset(roles))


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    if not settings.jwt_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="JWT authentication is not configured",
        )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    try:
        return _verify_token(credentials.credentials, settings.jwt_secret)
    except (ValueError, binascii.Error, UnicodeError, json.JSONDecodeError):
        raise _unauthorized() from None


def require_roles(*required_roles: str) -> Callable:
    if not required_roles or any(role not in _ALLOWED_ROLES for role in required_roles):
        raise ValueError("require_roles needs one or more known roles")

    def role_dependency(
        principal: Principal = Depends(get_current_principal),
    ) -> Principal:
        if not principal.roles.intersection(required_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role",
            )
        return principal

    return role_dependency
