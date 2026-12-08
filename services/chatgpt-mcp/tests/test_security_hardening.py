import asyncio
import httpx
from cryptography.hazmat.primitives import serialization

from kotsafe_mcp.config import Config
from kotsafe_mcp.oauth_as import FIREBASE_APP_SRI, FIREBASE_AUTH_SRI
from kotsafe_mcp.server import create_server


def pem_for(rsa_key) -> bytes:
    return rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def run_with_as(env, fn):
    cfg = Config(
        origin="https://mcp.example.test",
        issuer="https://mcp.example.test",
        jwks=env.config.jwks,
        client_ids=frozenset({"chatgpt"}),
        database=env.config.database,
        firebase_project=env.config.firebase_project,
        firebase_jwks=env.config.firebase_jwks,
        oauth_private_key_pem=pem_for(env.key),
        firebase_web_api_key="test-web-api-key",
        firebase_auth_domain="auth.example.test",
    )

    async def execute():
        mcp, app = create_server(cfg, env.store)
        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=cfg.origin) as client:
                await fn(client, cfg)

    asyncio.run(execute())


def test_authorize_sets_strict_csp_nonce_sri_and_deduped_cache_control(env):
    async def scenario(client, cfg):
        # 1. Protected resource metadata has a single Cache-Control header
        meta = await client.get("/.well-known/oauth-protected-resource/mcp")
        assert meta.status_code == 200
        cc_headers = meta.headers.get_list("cache-control")
        assert cc_headers == ["public, max-age=3600"]

        # 2. /oauth/authorize has strict nonce CSP and Firebase SRI hashes
        resp = await client.get("/oauth/authorize", params={
            "client_id": "chatgpt",
            "redirect_uri": "https://chatgpt.com/aip/callback",
            "response_type": "code",
            "code_challenge": "x" * 43,
            "code_challenge_method": "S256",
            "state": "abc",
        })
        assert resp.status_code == 200
        csp = resp.headers["content-security-policy"]
        assert "'nonce-" in csp
        assert "script-src 'nonce-" in csp
        assert "'unsafe-inline'" not in csp.split("style-src")[0]
        assert "frame-ancestors 'none'" in csp
        assert "https://auth.example.test" in csp
        assert resp.headers["x-frame-options"] == "DENY"
        assert FIREBASE_APP_SRI in resp.text
        assert FIREBASE_AUTH_SRI in resp.text
        assert "<script nonce=" in resp.text

    run_with_as(env, scenario)


def test_per_ip_dcr_rate_limit_and_active_client_eviction_protection(env):
    # Pre-populate 5000 idle + 1 active OAuth client
    env.store.set_owner("alice", True, "firebase-alice")
    now = env.now[0]
    active_cid = env.store.register_oauth_client(["https://chatgpt.com/active"])["client_id"]
    env.store.db.execute(
        "INSERT INTO oauth_refresh_tokens VALUES(?,?,?,?,?,0)",
        ("active_rt_digest", active_cid, "alice", '["kotsafe:status"]', now + 86400))
    for i in range(5000):
        env.store.db.execute(
            "INSERT INTO oauth_clients VALUES(?,?,?)",
            (f"kotsafe_dcr_old_{i}", '["https://chatgpt.com/old"]', now - 1000))
    env.store.db.execute("UPDATE oauth_clients SET created=? WHERE client_id=?", (now - 5000, active_cid))

    # Even though active_cid is the oldest timestamp, eviction deletes idle ones and preserves active_cid
    newest = env.store.register_oauth_client(["https://chatgpt.com/new"])["client_id"]
    assert env.store.oauth_client_exists(active_cid)
    assert env.store.oauth_client_exists(newest)

    # HTTP /oauth/register rejects duplicate CF-Connecting-IP headers & enforces per-IP 15/min cap
    async def scenario(client, cfg):
        bad = await client.post(
            "/oauth/register",
            headers=[("cf-connecting-ip", "1.2.3.4"), ("cf-connecting-ip", "5.6.7.8")],
            json={"redirect_uris": ["https://chatgpt.com/cb"]},
        )
        assert bad.status_code == 400
        for i in range(15):
            ok = await client.post(
                "/oauth/register",
                headers={"cf-connecting-ip": "198.51.100.10"},
                json={"redirect_uris": ["https://chatgpt.com/cb"]},
            )
            assert ok.status_code == 201
        limited = await client.post(
            "/oauth/register",
            headers={"cf-connecting-ip": "198.51.100.10"},
            json={"redirect_uris": ["https://chatgpt.com/cb"]},
        )
        assert limited.status_code == 429

        # Different IP still succeeds
        other = await client.post(
            "/oauth/register",
            headers={"cf-connecting-ip": "198.51.100.11"},
            json={"redirect_uris": ["https://chatgpt.com/cb"]},
        )
        assert other.status_code == 201

    run_with_as(env, scenario)
