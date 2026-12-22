from __future__ import annotations

import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ISSUER = "https://idp.example.local"
AUDIENCE = "zidsvault-admin"
KID = "lote3-test"


def generate_rsa() -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = KID
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return private_key, {"keys": [public_jwk]}


def mint_token(
    private_key: Any,
    *,
    role: str,
    scopes: list[str] | None = None,
    audience: str = AUDIENCE,
    issuer: str = ISSUER,
    expires_in: int = 300,
    extra: dict[str, Any] | None = None,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": f"user-{role}",
        "iat": now,
        "exp": now + expires_in,
        "role": role,
        "scopes": scopes or [],
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": KID})
