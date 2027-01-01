import json
import pytest
import httpx

from kotsafe_mcp.contracts import ACTION_CAPABILITY, Poll, READ_ACTIONS
from kotsafe_mcp.server import create_server


def _unpack(resp):
    value = resp.json()["result"]
    assert not value.get("isError"), value
    return value.get("structuredContent") or json.loads(value["content"][0]["text"])


@pytest.mark.anyio
async def test_soc_tools_roundtrip_and_parameter_validation(env):
    _, app = create_server(env.config, env.store)
    async with app.app.router.lifespan_context(app.app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=env.config.origin,
            headers={"Host": "mcp.example.test"},
        ) as client:
            caps = ("status", "traffic", "reports", "threat_intelligence", "firewall")
            actions = sorted(ACTION_CAPABILITY)
            assert Poll(permissions=list(caps), supported_actions=actions).supported_actions == actions
            creds = env.pair("alice", caps=caps, actions=actions)
            dev_hdr = {"Authorization": "Bearer " + creds["device_token"]}
            mcp_hdr = {
                "Authorization": "Bearer " + env.token(
                    scope="kotsafe:status kotsafe:traffic kotsafe:reports kotsafe:threat_intelligence kotsafe:firewall"
                ),
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            }

            # 1. Queue & complete get_soc_posture
            op = _unpack(await client.post("/mcp", headers=mcp_hdr, json={
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "get_soc_posture", "arguments": {
                    "device_id": creds["device_id"], "request_id": "soc-posture-000001"}},
            }))
            delivered = (await client.post("/agent/poll", headers=dev_hdr, json={
                "permissions": list(caps), "supported_actions": actions})).json()
            assert delivered["command"]["action"] == "get_soc_posture"
            await client.post("/agent/result", headers=dev_hdr, json={
                "operation_id": op["operation_id"], "status": "SUCCEEDED",
                "data": {"overall_score": 88, "stalkerware_threat_count": 0},
            })
            done = _unpack(await client.post("/mcp", headers=mcp_hdr, json={
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "get_operation", "arguments": {"operation_id": op["operation_id"]}},
            }))
            assert done["data"]["overall_score"] == 88

            # 2. Validation rejects spaces in indicator and invalid package/IP in contain_threat
            bad_ioc = await client.post("/mcp", headers=mcp_hdr, json={
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "lookup_threat_indicator", "arguments": {
                    "device_id": creds["device_id"], "indicator": "bad host.com", "request_id": "soc-ioc-bad-00001"}},
            })
            assert bad_ioc.json().get("error") or bad_ioc.json().get("result", {}).get("isError")

            bad_ip = await client.post("/mcp", headers=mcp_hdr, json={
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "contain_threat", "arguments": {
                    "device_id": creds["device_id"], "target": "not-an-ip", "target_type": "ip",
                    "reason": "test", "request_id": "soc-ip-bad-000001"}},
            })
            assert bad_ip.json().get("error") or bad_ip.json().get("result", {}).get("isError")

            # 3. Valid contain_threat dispatches & lookup_threat_indicator counts as read action
            assert "lookup_threat_indicator" in READ_ACTIONS
            assert "get_soc_posture" in READ_ACTIONS
            assert "get_network_incidents" in READ_ACTIONS
            assert "contain_threat" not in READ_ACTIONS
            contain_op = _unpack(await client.post("/mcp", headers=mcp_hdr, json={
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "contain_threat", "arguments": {
                    "device_id": creds["device_id"], "target": "evil.example", "target_type": "domain",
                    "reason": "C2 domain", "request_id": "soc-contain-00001"}},
            }))
            assert contain_op["status"] == "QUEUED"


@pytest.mark.parametrize(("action", "cap", "extra"), [
    ("get_detection_engine_status", "status", {}),
    ("get_incident_timeline", "traffic", {}),
    ("get_false_positive_statistics", "traffic", {}),
    ("investigate_security_finding", "traffic", {"incident_id": "a" * 64}),
    ("get_incident_evidence", "traffic", {"incident_id": "a" * 64}),
    ("get_application_integrity", "traffic", {"incident_id": "a" * 64}),
    ("get_tls_fingerprint_history", "traffic", {"incident_id": "a" * 64}),
    ("get_threat_confidence", "traffic", {"incident_id": "a" * 64}),
    ("reanalyze_security_finding", "traffic", {"incident_id": "a" * 64}),
    ("submit_false_positive_feedback", "traffic", {"incident_id": "a" * 64}),
    ("get_protection_timeline", "status", {}),
    ("get_shared_scan_report", "reports", {"report_ref": "67257a17-435e-4851-a884-780db8f38a9a"}),
])
def test_history_and_report_reference_are_delivered_with_scoped_access(env, action, cap, extra):
    from test_protocol import run, call, unpack

    async def scenario(client):
        device = env.pair(caps=(cap,), actions=(action,))["device_id"]
        args = {"device_id": device, "request_id": "test-history-report-0001", **extra}
        response = await call(client, env, action, args, token=env.token(scope="kotsafe:" + cap))
        assert unpack(response)["status"] == "QUEUED"
        cmd = env.store.poll(device, [cap], [action])["command"]
        assert cmd["action"] == action
        assert cmd["parameters"] == extra

    run(env, scenario)
