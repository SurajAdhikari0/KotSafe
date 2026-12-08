import base64
import hashlib
import json
import re
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import pytest

from kotsafe_mcp.config import Config
from kotsafe_mcp.oauth_as import load_signing_key
from kotsafe_mcp.server import create_server


def _oauth_server(env, tmp_path):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _, pub_jwk = load_signing_key(pem)
    cfg = Config(
        "https://mcp.example.test",
        "https://mcp.example.test",
        {"keys": [pub_jwk]},
        frozenset({"chatgpt-static"}),
        str(tmp_path / "oauth_state.sqlite3"),
        env.config.firebase_project,
        env.config.firebase_jwks,
        oauth_private_key_pem=pem,
        firebase_web_api_key="test-firebase-api-key",
        firebase_auth_domain="auth.example.test",
    )
    return cfg, pem


@pytest.mark.anyio
async def test_silent_self_enroll_plus_firebase_oauth_and_mcp_roundtrip(env, tmp_path):
    cfg, _ = _oauth_server(env, tmp_path)
    from kotsafe_mcp.store import Store

    store = Store(cfg.database, clock=lambda: env.now[0])
    try:
        _, app = create_server(cfg, store)
        diana_fb = env.firebase_token(sub="firebase-diana")

        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=cfg.origin,
                headers={"Host": "mcp.example.test"},
                follow_redirects=False,
            ) as client:
                # 1. Discovery + JWKS (no private parameters leaked)
                as_meta = await client.get("/.well-known/oauth-authorization-server")
                assert as_meta.status_code == 200
                meta_json = as_meta.json()
                assert meta_json["issuer"] == cfg.origin
                assert "S256" in meta_json["code_challenge_methods_supported"]
                assert "kotsafe:status" in meta_json["scopes_supported"]

                jwks_resp = await client.get("/.well-known/jwks.json")
                assert jwks_resp.status_code == 200
                assert all("d" not in k for k in jwks_resp.json()["keys"])

                # 2. DCR allows ChatGPT redirect and blocks untrusted redirects
                bad_dcr = await client.post("/oauth/register", json={"redirect_uris": ["https://evil.example/cb"]})
                assert bad_dcr.status_code == 400
                dcr = await client.post("/oauth/register", json={
                    "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
                })
                assert dcr.status_code == 201
                client_id = dcr.json()["client_id"]

                # 3. Silent 1-tap phone enrollment via Firebase ID token
                enroll = await client.post(
                    "/agent/self-enroll",
                    headers={"Authorization": "Bearer " + diana_fb},
                    json={"device_name": "Galaxy S25", "capabilities": ["status", "reports"]},
                )
                assert enroll.status_code == 200
                creds = enroll.json()
                assert creds["granted_capabilities"] == ["reports", "status"]

                poll = await client.post(
                    "/agent/poll",
                    headers={"Authorization": "Bearer " + creds["device_token"]},
                    json={"permissions": ["status", "reports"], "supported_actions": ["get_device_status"]},
                )
                assert poll.status_code == 200

                # 4. ChatGPT initiates PKCE OAuth flow -> /oauth/authorize -> Firebase sign-in
                verifier = "diana_pkce_verifier_" + ("x" * 30)
                challenge = base64.urlsafe_b64encode(
                    hashlib.sha256(verifier.encode("ascii")).digest()
                ).rstrip(b"=").decode("ascii")
                auth_get = await client.get("/oauth/authorize", params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "chatgpt-state-99",
                })
                assert auth_get.status_code == 200
                assert "Authorize ChatGPT" in auth_get.text
                match = re.search(r'"csrf":\s*"([A-Za-z0-9_-]{43})"', auth_get.text)
                assert match is not None
                csrf = match.group(1)

                # Wrong CSRF or bad Firebase token is rejected
                bad_post = await client.post("/oauth/authorize", json={
                    "csrf": "a" * 43,
                    "client_id": client_id,
                    "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                    "state": "chatgpt-state-99",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scopes": ["kotsafe:status"],
                    "firebase_id_token": diana_fb,
                })
                assert bad_post.status_code == 403

                auth_post = await client.post("/oauth/authorize", json={
                    "csrf": csrf,
                    "client_id": client_id,
                    "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                    "state": "chatgpt-state-99",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scopes": ["kotsafe:status", "kotsafe:reports"],
                    "firebase_id_token": diana_fb,
                })
                assert auth_post.status_code == 200
                redir = auth_post.json()["redirect_to"]
                assert redir.startswith("https://chatgpt.com/connector_platform_oauth_redirect?")
                code = parse_qs(urlsplit(redir).query)["code"][0]

                # 5. Token exchange via application/x-www-form-urlencoded + PKCE verification
                bad_pkce = await client.post("/oauth/token", data={
                    "grant_type": "authorization_code",
                    "client_id": client_id,
                    "code": code,
                    "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                    "code_verifier": "wrong_" + ("y" * 40),
                })
                assert bad_pkce.status_code == 400

                tok = await client.post("/oauth/token", data={
                    "grant_type": "authorization_code",
                    "client_id": client_id,
                    "code": code,
                    "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                    "code_verifier": verifier,
                })
                assert tok.status_code == 200
                tok_data = tok.json()
                access_token = tok_data["access_token"]
                refresh_token = tok_data["refresh_token"]

                # 6. Call MCP server over StreamableHTTP with that access token
                mcp_headers = {
                    "Authorization": "Bearer " + access_token,
                    "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": "2025-11-25",
                }
                listed = await client.post("/mcp", headers=mcp_headers, json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "list_devices", "arguments": {}},
                })
                assert listed.status_code == 200
                res_obj = listed.json()["result"]
                assert not res_obj.get("isError"), res_obj
                unpacked = res_obj.get("structuredContent") or json.loads(res_obj["content"][0]["text"])
                devices_result = unpacked["devices"]
                assert len(devices_result) == 1
                assert devices_result[0]["device_id"] == creds["device_id"]

                tools_resp = await client.post("/mcp", headers=mcp_headers, json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/list",
                    "params": {},
                })
                assert tools_resp.status_code == 200
                by_name = {t["name"]: t["annotations"] for t in tools_resp.json()["result"]["tools"]}
                assert by_name["get_device_status"]["readOnlyHint"] is True
                assert by_name["get_security_report"]["destructiveHint"] is False
                assert by_name["start_scan"]["destructiveHint"] is False
                assert by_name["set_firewall_state"]["destructiveHint"] is True

                # 7. Refresh token rotates once and revoke invalidates it
                refreshed = await client.post("/oauth/token", data={
                    "grant_type": "refresh_token",
                    "client_id": client_id,
                    "refresh_token": refresh_token,
                })
                assert refreshed.status_code == 200
                new_refresh = refreshed.json()["refresh_token"]
                replay_refresh = await client.post("/oauth/token", data={
                    "grant_type": "refresh_token",
                    "client_id": client_id,
                    "refresh_token": refresh_token,
                })
                assert replay_refresh.status_code == 400
                rev = await client.post("/oauth/revoke", data={"token": new_refresh})
                assert rev.status_code == 200
                after_rev = await client.post("/oauth/token", data={
                    "grant_type": "refresh_token",
                    "client_id": client_id,
                    "refresh_token": new_refresh,
                })
                assert after_rev.status_code == 400
    finally:
        store.close()


@pytest.mark.anyio
async def test_revoked_phone_reconnects_with_selected_grants_and_completes_status(env, tmp_path):
    cfg, _ = _oauth_server(env, tmp_path)
    _, app = create_server(cfg, env.store)
    uid = "firebase-reconnect"
    identity = {"Authorization": "Bearer " + env.firebase_token(sub=uid)}
    status = {"permissions": ["status"], "supported_actions": ["get_device_status"]}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=cfg.origin) as client:
        async def enroll(caps):
            response = await client.post("/agent/self-enroll", headers=identity,
                                         json={"device_name": "Galaxy S25", "capabilities": caps})
            assert response.status_code == 200
            return response.json()

        original = await enroll(["status", "vpn"])
        old = {"Authorization": "Bearer " + original["device_token"]}
        assert (await client.post("/agent/disconnect", headers=old, json={})).status_code == 200
        rejected = await client.post("/agent/poll", headers=old, json=status)
        assert rejected.status_code == 403 and rejected.json() == {"error": "access_denied"}
        scopes = frozenset({"kotsafe:status"})
        assert env.store.list_devices(uid, scopes, 75) == []

        replacement = await enroll(["status"])
        assert replacement["granted_capabilities"] == ["status"]
        device = replacement["device_id"]
        new = {"Authorization": "Bearer " + replacement["device_token"]}
        assert (await client.post("/agent/poll", headers=new, json=status)).status_code == 200
        assert [row["device_id"] for row in env.store.list_devices(uid, scopes, 75)] == [device]
        owner = env.principal(uid, scopes=scopes)
        op = env.store.submit(owner, device, "get_device_status", {}, "reconnect-status-01", 75, 120)
        command = (await client.post("/agent/poll", headers=new, json=status)).json()["command"]
        assert command["operation_id"] == op["operation_id"]
        result = {"operation_id": op["operation_id"], "status": "SUCCEEDED", "data": {"vpn_capture_active": False}}
        assert (await client.post("/agent/result", headers=new, json=result)).status_code == 200
        assert env.store.operation(owner, op["operation_id"], 75)["status"] == "SUCCEEDED"
