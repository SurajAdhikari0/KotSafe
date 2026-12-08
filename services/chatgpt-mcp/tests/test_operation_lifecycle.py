import asyncio
import json
import sqlite3
import httpx

from kotsafe_mcp.server import create_server
from kotsafe_mcp.store import Store


def run(env, fn):
    async def execute():
        mcp, app = create_server(env.config, env.store)
        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=env.config.origin) as client:
                await fn(client)
    asyncio.run(execute())


def unpack(response):
    value = response.json()["result"]
    assert not value.get("isError"), value
    return value.get("structuredContent") or json.loads(value["content"][0]["text"])


async def call_mcp(client, env, name, args=None, token=None):
    headers = {
        "Authorization": "Bearer " + (token or env.token(scope="kotsafe:status kotsafe:firewall kotsafe:vpn")),
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }
    return await client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": args or {}},
    })


def test_full_state_machine_transitions_and_audit_fields(env):
    async def scenario(client):
        d = env.pair(caps=("status", "firewall", "vpn"), actions=("set_firewall_state",))
        dev_headers = {"Authorization": "Bearer " + d["device_token"]}
        req_id = "firewall-req-000001"
        queued = await call_mcp(client, env, "set_firewall_state", {
            "device_id": d["device_id"], "enabled": True, "request_id": req_id,
        })
        op = unpack(queued)
        assert op["status"] == "QUEUED"
        assert op["request_id"] == req_id

        poll_resp = await client.post("/agent/poll", headers=dev_headers, json={
            "permissions": ["status", "firewall", "vpn"],
            "supported_actions": ["set_firewall_state"],
        })
        cmd = poll_resp.json()["command"]
        assert cmd["operation_id"] == op["operation_id"]
        assert cmd["request_id"] == req_id

        for state, msg in (
            ("AWAITING_APPROVAL", "Waiting for local firewall confirmation"),
            ("APPROVED", "Approved by local user"),
            ("EXECUTING", "Starting CaptureService VPN engine"),
            ("VERIFYING", "Verifying native firewall engine running"),
        ):
            r = await client.post("/agent/state", headers=dev_headers, json={
                "operation_id": op["operation_id"],
                "state": state,
                "diagnostic_message": msg,
            })
            assert r.status_code == 200 and r.json()["status"] == state

        # Duplicate progress update is idempotent
        dup = await client.post("/agent/state", headers=dev_headers, json={
            "operation_id": op["operation_id"],
            "state": "VERIFYING",
            "diagnostic_message": "Retry verifying packet",
        })
        assert dup.status_code == 200 and dup.json()["duplicate"] is True

        # Finish + safe identical terminal retry
        payload = {
            "operation_id": op["operation_id"],
            "status": "SUCCEEDED",
            "diagnostic_message": "Firewall engine verified active",
            "data": {"observed_at": env.now[0], "firewall_engine_running": True, "vpn_capture_active": True},
        }
        fin1 = await client.post("/agent/result", headers=dev_headers, json=payload)
        fin2 = await client.post("/agent/result", headers=dev_headers, json=payload)
        assert fin1.status_code == 200 and fin1.json()["status"] == "SUCCEEDED"
        assert fin2.status_code == 200 and fin2.json()["duplicate"] is True

        # Check complete persisted transition history via new Store instance (restart persistence)
        reopened = Store(env.config.database, clock=lambda: env.now[0])
        try:
            detail = reopened.operation(env.principal(scopes=["kotsafe:status", "kotsafe:firewall"]), op["operation_id"], 75)
        finally:
            reopened.close()

        assert detail["status"] == "SUCCEEDED"
        assert detail["request_id"] == req_id
        states = [t["new_state"] for t in detail["transitions"]]
        assert states == ["QUEUED", "DELIVERED", "AWAITING_APPROVAL", "APPROVED", "EXECUTING", "VERIFYING", "SUCCEEDED"]
        for prev_step, cur_step in zip([None] + states[:-1], detail["transitions"]):
            assert cur_step["operation_id"] == op["operation_id"]
            assert cur_step["request_id"] == req_id
            assert cur_step["device_id"] == d["device_id"]
            assert cur_step["action"] == "set_firewall_state"
            assert cur_step["previous_state"] == prev_step
            assert cur_step["timestamp"] > 0
            assert cur_step["expires_at"] > 0

    run(env, scenario)


def test_deterministic_failure_preserves_error_code_not_unknown(env):
    async def scenario(client):
        d = env.pair(caps=("status", "firewall"), actions=("set_firewall_state",))
        dev_headers = {"Authorization": "Bearer " + d["device_token"]}
        op = unpack(await call_mcp(client, env, "set_firewall_state", {
            "device_id": d["device_id"], "enabled": True, "request_id": "firewall-req-000002",
        }))
        await client.post("/agent/poll", headers=dev_headers, json={
            "permissions": ["status", "firewall"], "supported_actions": ["set_firewall_state"],
        })
        await client.post("/agent/state", headers=dev_headers, json={
            "operation_id": op["operation_id"], "state": "EXECUTING",
        })
        res = await client.post("/agent/result", headers=dev_headers, json={
            "operation_id": op["operation_id"],
            "status": "FAILED",
            "error_code": "VPN_CONSENT_REQUIRED",
            "diagnostic_message": "Android VPN consent has not been granted in KotSafe",
            "data": {"reason": "Android VPN consent has not been granted in KotSafe", "error_code": "VPN_CONSENT_REQUIRED"},
        })
        assert res.status_code == 200
        detail = env.store.operation(env.principal(scopes=["kotsafe:status", "kotsafe:firewall"]), op["operation_id"], 75)
        assert detail["status"] == "FAILED"
        assert detail["error_code"] == "VPN_CONSENT_REQUIRED"
        assert "VPN consent" in detail["diagnostic_message"]

    run(env, scenario)


def test_approval_timeout_and_execution_timeout_states(env):
    d = env.pair(caps=("status", "firewall"), actions=("set_firewall_state",))
    p = env.principal(scopes=["kotsafe:status", "kotsafe:firewall"])
    op1 = env.store.submit(p, d["device_id"], "set_firewall_state", {"enabled": True}, "req-approval-timeout-01", 75, 60)
    env.store.poll(d["device_id"], ["status", "firewall"], ["set_firewall_state"])
    env.store.transition_progress(d["device_id"], op1["operation_id"], "AWAITING_APPROVAL", None, "Notification posted")
    env.now[0] += 61
    assert env.store.sweep_expired() == 1
    env.store.poll(d["device_id"], ["status", "firewall"], ["set_firewall_state"])
    res1 = env.store.operation(p, op1["operation_id"], 75)
    assert res1["status"] == "EXPIRED"
    assert res1["transitions"][-1]["previous_state"] == "AWAITING_APPROVAL"
    assert res1["transitions"][-1]["new_state"] == "EXPIRED"

    # An operation left in EXECUTING after expiry genuinely becomes UNKNOWN
    op2 = env.store.submit(p, d["device_id"], "set_firewall_state", {"enabled": True}, "req-exec-timeout-00001", 75, 60)
    env.store.poll(d["device_id"], ["status", "firewall"], ["set_firewall_state"])
    env.store.transition_progress(d["device_id"], op2["operation_id"], "EXECUTING", None, "Starting VPN")
    env.now[0] += 61
    assert env.store.sweep_expired() == 1
    env.store.poll(d["device_id"], ["status", "firewall"], ["set_firewall_state"])
    res2 = env.store.operation(p, op2["operation_id"], 75)
    assert res2["status"] == "UNKNOWN"
    assert res2["error_code"] == "OPERATION_TIMED_OUT"


def test_store_migrates_legacy_operations_schema(tmp_path):
    db_file = tmp_path / "legacy.sqlite3"
    con = sqlite3.connect(str(db_file))
    con.executescript("""
      CREATE TABLE owners (subject TEXT PRIMARY KEY, enabled INTEGER NOT NULL);
      CREATE TABLE revoked (jti TEXT PRIMARY KEY, expires INTEGER NOT NULL);
      CREATE TABLE devices (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL,
        bootstrap TEXT UNIQUE, bootstrap_expires INTEGER, token TEXT UNIQUE,
        token_expires INTEGER, active INTEGER NOT NULL DEFAULT 1,
        seen INTEGER NOT NULL DEFAULT 0, permissions TEXT NOT NULL DEFAULT '[]',
        supported TEXT NOT NULL DEFAULT '[]');
      CREATE TABLE grants (subject TEXT NOT NULL, device TEXT NOT NULL, permissions TEXT NOT NULL, PRIMARY KEY(subject,device));
      CREATE TABLE operations (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL,
        action TEXT NOT NULL, arguments TEXT NOT NULL, scope TEXT NOT NULL,
        idem TEXT NOT NULL, token_jti TEXT NOT NULL, token_expires INTEGER NOT NULL,
        status TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
        result TEXT, UNIQUE(owner,device,idem));
    """)
    con.close()
    migrated = Store(str(db_file))
    try:
        cols = {r["name"] for r in migrated.db.execute("PRAGMA table_info(operations)")}
        assert {"error_code", "diagnostic_message"} <= cols
        assert migrated.db.execute("SELECT name FROM sqlite_master WHERE name='operation_transitions'").fetchone()
    finally:
        migrated.close()
