import asyncio
import base64
import time

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from kotsafe_mcp.auth import Verifier
from kotsafe_mcp.config import Config
from kotsafe_mcp.store import Store


def _jwk(pub, kid: str) -> dict:
    nums = pub.public_numbers()
    enc = lambda n: base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": enc(nums.n), "e": enc(nums.e)}


def _cfg(local_jwk, ext_jwk, fb_jwk):
    return Config(
        origin="https://mcp.kotsafe.com",
        issuer="https://mcp.kotsafe.com",
        jwks={"keys": [local_jwk]},
        client_ids=frozenset({"chatgpt"}),
        database=":memory:",
        firebase_project="kotsafe-9b782",
        firebase_jwks={"keys": [fb_jwk]},
        external_issuer="https://kotsafe.com",
        external_jwks={"keys": [ext_jwk]},
        external_introspect_url="https://kotsafe.com/oauth/introspect",
    )


def test_dual_issuer_accepts_external_at_jwt_and_rejects_id_token_or_revoked(tmp_path):
    local_key = rsa.generate_private_key(65537, 2048)
    ext_key = rsa.generate_private_key(65537, 2048)
    fb_key = rsa.generate_private_key(65537, 2048)
    cfg = _cfg(_jwk(local_key.public_key(), "local-1"), _jwk(ext_key.public_key(), "kotsafe-oidc-1"), _jwk(fb_key.public_key(), "fb-1"))
    store = Store(str(tmp_path / "state.sqlite3"))

    now = int(time.time())
    at_jwt = jwt.encode(
        {
            "iss": "https://kotsafe.com",
            "sub": "firebase-uid-123",
            "aud": "https://mcp.kotsafe.com/mcp",
            "client_id": "kotsafe-chatgpt-mcp",
            "azp": "kotsafe-chatgpt-mcp",
            "jti": "jti-ext-1",
            "scope": "openid email kotsafe:status kotsafe:exit_nodes",
            "iat": now,
            "exp": now + 900,
        },
        ext_key,
        algorithm="RS256",
        headers={"kid": "kotsafe-oidc-1", "typ": "at+jwt"},
    )
    id_jwt = jwt.encode(
        {
            "iss": "https://kotsafe.com",
            "sub": "firebase-uid-123",
            "aud": "https://mcp.kotsafe.com/mcp",
            "client_id": "kotsafe-chatgpt-mcp",
            "jti": "jti-id-1",
            "scope": "openid email kotsafe:status",
            "iat": now,
            "exp": now + 900,
        },
        ext_key,
        algorithm="RS256",
        headers={"kid": "kotsafe-oidc-1", "typ": "id_token"},
    )

    async def allow(_t, _s, _c):
        return True

    async def deny(_t, _s, _c):
        return False

    v_allow = Verifier(cfg, store, introspect_checker=allow)
    parsed = asyncio.run(v_allow.verify_token(at_jwt))
    assert parsed is not None
    assert parsed.subject == "firebase-uid-123"
    assert parsed.client_id == "kotsafe-chatgpt-mcp"
    assert set(parsed.scopes) == {"kotsafe:status", "kotsafe:exit_nodes"}

    # ID tokens rejected even with valid signature and active introspect
    assert asyncio.run(v_allow.verify_token(id_jwt)) is None

    # Revoked external tokens fail closed
    v_deny = Verifier(cfg, store, introspect_checker=deny)
    assert asyncio.run(v_deny.verify_token(at_jwt)) is None

    # Local issuer tokens continue to work alongside external issuer
    store.set_owner("firebase-uid-local", True, "acct-1")
    local_jwt = jwt.encode(
        {
            "iss": "https://mcp.kotsafe.com",
            "sub": "firebase-uid-local",
            "aud": "https://mcp.kotsafe.com/mcp",
            "client_id": "chatgpt",
            "jti": "jti-local-1",
            "scope": "kotsafe:status",
            "iat": now,
            "exp": now + 900,
        },
        local_key,
        algorithm="RS256",
        headers={"kid": "local-1"},
    )
    local_parsed = asyncio.run(v_deny.verify_token(local_jwt))
    assert local_parsed is not None
    assert local_parsed.subject == "firebase-uid-local"
    store.revoke_token("jti-local-1", now + 900)
    assert asyncio.run(v_deny.verify_token(local_jwt)) is None
