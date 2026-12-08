import base64
import hashlib
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest

from kotsafe_mcp.config import Config
from kotsafe_mcp.server import create_server


def _connect_app(env):
    cfg = Config(
        env.config.origin,
        env.config.issuer,
        env.config.jwks,
        env.config.client_ids,
        env.config.database,
        env.config.firebase_project,
        env.config.firebase_jwks,
        authorization_endpoint="https://auth.example.test/authorize",
        token_endpoint="https://auth.example.test/oauth/token",
    )
    seen = {}

    async def exchange(token_ep, client_id, code, code_verifier, redirect_uri):
        seen.update(
            token_ep=token_ep,
            client_id=client_id,
            code=code,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
        )
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )
        seen["computed_challenge"] = challenge
        claims = {
            "iss": cfg.issuer,
            "aud": client_id,
            "sub": seen.get("next_sub", "google-oauth2|charlie-1"),
            "nonce": seen["nonce_for_code"],
            "iat": int(time.time()) - 1,
            "exp": int(time.time()) + 36000,
        }
        id_token = jwt.encode(claims, env.key, algorithm="RS256", headers={"kid": "test-key"})
        return {"id_token": id_token, "token_type": "Bearer"}

    _, app = create_server(cfg, env.store, oauth_exchange=exchange)
    return app, seen


@pytest.mark.anyio
async def test_self_service_connect_happy_path_and_mcp_visibility(env):
    app, seen = _connect_app(env)
    charlie_fb = env.firebase_token(sub="firebase-charlie")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=env.config.origin,
        headers={"Host": "mcp.example.test"},
        follow_redirects=False,
    ) as client:
        start = await client.post(
            "/connect/start",
            headers={"Authorization": "Bearer " + charlie_fb},
            json={"device_name": "Galaxy S25", "capabilities": ["status", "traffic", "vpn"]},
        )
        assert start.status_code == 200
        authorize_url = start.json()["authorize_url"]
        session = parse_qs(urlsplit(authorize_url).query)["session"][0]

        auth_resp = await client.get(f"/connect/authorize?session={session}")
        assert auth_resp.status_code == 302
        auth_query = parse_qs(urlsplit(auth_resp.headers["location"]).query)
        assert auth_query["code_challenge_method"] == ["S256"]
        assert auth_query["client_id"] == ["chatgpt"]
        seen["nonce_for_code"] = auth_query["nonce"][0]

        cb_resp = await client.get(
            "/connect/callback",
            params={"code": "auth0-code-123", "state": auth_query["state"][0]},
        )
        assert cb_resp.status_code == 302
        location = cb_resp.headers["location"]
        assert location.startswith("kotsafe://chatgpt-pair?handoff=")
        handoff = parse_qs(urlsplit(location).query)["handoff"][0]
        assert seen["computed_challenge"] == auth_query["code_challenge"][0]

        # Wrong Firebase account cannot steal another user's handoff.
        bob_try = await client.post(
            "/agent/complete-handoff",
            headers={"Authorization": "Bearer " + env.firebase_token(sub="firebase-bob")},
            json={"handoff": handoff},
        )
        assert bob_try.status_code == 403

        done = await client.post(
            "/agent/complete-handoff",
            headers={"Authorization": "Bearer " + charlie_fb},
            json={"handoff": handoff},
        )
        assert done.status_code == 200
        creds = done.json()
        assert len(creds["device_id"]) == 32
        assert len(creds["device_token"]) == 43
        assert creds["granted_capabilities"] == ["status", "traffic", "vpn"]

        # Handoff cannot be replayed.
        replay = await client.post(
            "/agent/complete-handoff",
            headers={"Authorization": "Bearer " + charlie_fb},
            json={"handoff": handoff},
        )
        assert replay.status_code == 403

        # Device polls and is immediately visible to ChatGPT OAuth token.
        poll = await client.post(
            "/agent/poll",
            headers={"Authorization": "Bearer " + creds["device_token"]},
            json={"permissions": ["status", "traffic", "vpn"], "supported_actions": ["get_device_status"]},
        )
        assert poll.status_code == 200
        devices = env.store.list_devices("google-oauth2|charlie-1", frozenset({"kotsafe:status"}), 75)
        assert len(devices) == 1
        assert devices[0]["device_id"] == creds["device_id"]


@pytest.mark.anyio
async def test_connect_callback_rejects_missing_cookie_and_replay_and_bad_nonce(env):
    app, seen = _connect_app(env)
    alice_fb = env.firebase_token(sub="firebase-alice")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=env.config.origin,
        headers={"Host": "mcp.example.test"},
        follow_redirects=False,
    ) as client:
        start = await client.post(
            "/connect/start",
            headers={"Authorization": "Bearer " + alice_fb},
            json={"device_name": "Phone", "capabilities": ["status"]},
        )
        session = parse_qs(urlsplit(start.json()["authorize_url"]).query)["session"][0]
        auth_resp = await client.get(f"/connect/authorize?session={session}")
        state = parse_qs(urlsplit(auth_resp.headers["location"]).query)["state"][0]
        seen["nonce_for_code"] = "wrong-nonce"

        # Without browser-binding cookie -> error redirect (CSRF blocked)
        client.cookies.clear()
        no_cookie = await client.get("/connect/callback", params={"code": "c1", "state": state})
        assert no_cookie.status_code == 302
        assert no_cookie.headers["location"] == "kotsafe://chatgpt-pair?status=error"

        # New authorize call sets fresh cookie, but bad ID token nonce still fails cleanly.
        auth2 = await client.get(f"/connect/authorize?session={session}")
        state2 = parse_qs(urlsplit(auth2.headers["location"]).query)["state"][0]
        bad_nonce = await client.get("/connect/callback", params={"code": "c2", "state": state2})
        assert bad_nonce.status_code == 302
        assert bad_nonce.headers["location"] == "kotsafe://chatgpt-pair?status=error"

        # Replaying consumed state fails too.
        replay = await client.get("/connect/callback", params={"code": "c2", "state": state2})
        assert replay.status_code == 302
        assert replay.headers["location"] == "kotsafe://chatgpt-pair?status=error"
