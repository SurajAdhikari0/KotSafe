import asyncio
import json
import httpx
import pytest
from kotsafe_mcp.server import create_server


def run(env, function):
    async def execute():
        mcp, app = create_server(env.config, env.store)
        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=env.config.origin) as client:
                await function(client)
    asyncio.run(execute())


async def call(client, env, name, args=None, token=None):
    headers = {"Authorization": "Bearer " + (token or env.token()),
               "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
    response = await client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1,
        "method": "tools/call", "params": {"name": name, "arguments": args or {}}})
    return response


def unpack(response):
    value = response.json()["result"]
    assert not value.get("isError"), value
    return value.get("structuredContent") or json.loads(value["content"][0]["text"])


def test_real_sdk_authenticated_roundtrip_and_cross_owner_rejection(env):
    async def scenario(client):
        pair = env.store.pair("alice", "Phone", {"status"})
        response = await client.post("/agent/enroll", headers={"Authorization": "Bearer " + env.firebase_token()}, json={"code": pair["pairing_code"]})
        assert response.status_code == 200
        d = response.json(); device_headers = {"Authorization": "Bearer " + d["device_token"]}
        await client.post("/agent/poll", headers=device_headers, json={"permissions": ["status"], "supported_actions": ["get_device_status"]})
        listing = unpack(await call(client, env, "list_devices"))
        assert listing["devices"][0]["device_id"] == d["device_id"]
        op = unpack(await call(client, env, "get_device_status", {"device_id": d["device_id"], "request_id": "retry-key-00000001"}))
        delivery = await client.post("/agent/poll", headers=device_headers, json={"permissions": ["status"], "supported_actions": ["get_device_status"]})
        assert delivery.json()["command"]["operation_id"] == op["operation_id"]
        result = await client.post("/agent/result", headers=device_headers, json={"operation_id": op["operation_id"], "status": "SUCCEEDED", "data": {"vpn_capture_active": True}})
        assert result.status_code == 200
        completed = unpack(await call(client, env, "get_operation", {"operation_id": op["operation_id"]}))
        assert completed["status"] == "SUCCEEDED" and completed["data"]["vpn_capture_active"]
        stolen = await call(client, env, "get_operation", {"operation_id": op["operation_id"]}, token=env.token("bob"))
        assert stolen.json()["result"]["isError"]
        assert "vpn_capture_active" not in stolen.text
    run(env, scenario)


def test_unauthenticated_request_and_device_token_cannot_call_mcp(env):
    async def scenario(client):
        response = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert response.status_code == 401
        assert "resource_metadata=" in response.headers["www-authenticate"]
        d = env.pair()
        response = await call(client, env, "list_devices", token=d["device_token"])
        assert response.status_code == 401
        meta = await client.get("/.well-known/oauth-protected-resource/mcp")
        assert meta.status_code == 200
        assert meta.json()["resource"] == env.config.resource
    run(env, scenario)


@pytest.mark.parametrize("headers,status", [({"host": "evil.example"},421), ({"origin": "https://evil.example"},403)])
def test_rebinding_and_cross_origin_requests_blocked(env, headers, status):
    async def scenario(client):
        response = await client.post("/agent/enroll", headers=headers, json={"code": "x" * 43})
        assert response.status_code == status
    run(env, scenario)


def test_bounded_and_strict_json_and_tool_arguments(env):
    async def scenario(client):
        response = await client.post("/agent/enroll", content=b"x" * 33000)
        assert response.status_code == 413
        for value in [b'{"code":"a","code":"b"}', b'{"x":NaN}', b'['*30+b'0'+b']'*30]:
            assert (await client.post("/agent/enroll", content=value)).status_code == 400
        response = await call(client, env, "list_devices", {"user_id": "bob"})
        assert response.json()["error"]["code"] == -32602
        response = await client.post("/agent/enroll", headers={"Authorization": "Bearer " + env.firebase_token()}, json={"code": "x" * 43, "owner": "bob"})
        assert response.status_code == 400
    run(env, scenario)


def test_bool_coercion_and_wrong_account_enrollment_are_rejected(env):
    async def scenario(client):
        pair = env.store.pair("alice", "Phone", {"status"})
        wrong = await client.post("/agent/enroll", headers={"Authorization": "Bearer " + env.firebase_token("firebase-bob")},
                                  json={"code": pair["pairing_code"]})
        assert wrong.status_code == 403
        # Correct owner can still use the code after the failed attempt.
        right = await client.post("/agent/enroll", headers={"Authorization": "Bearer " + env.firebase_token()},
                                  json={"code": pair["pairing_code"]})
        assert right.status_code == 200
        response = await call(client, env, "set_vpn_state", {"device_id": "device", "request_id": "retry-key-00000001", "enabled": "false"})
        assert response.json()["result"]["isError"]
    run(env, scenario)
