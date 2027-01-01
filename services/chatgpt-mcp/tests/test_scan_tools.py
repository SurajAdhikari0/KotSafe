import pytest
from typing import get_args
from kotsafe_mcp.contracts import ACTION_CAPABILITY, Action, Poll, Denied
from test_protocol import run, call, unpack

JOB = "398cc558-2056-4c46-a61e-4a4308f5463e"
TOOLS = [
    ("get_scan_status", "scans", {"scan_job_id": JOB}, {"schema_version": 1, "job": {"scan_job_id": JOB, "state": "QUEUED"}}),
    ("control_scan", "scans", {"scan_job_id": JOB, "command": "PAUSE"}, {"schema_version": 1, "job": {"scan_job_id": JOB, "state": "PAUSING"}}),
    ("list_scan_jobs", "scans", {}, {"schema_version": 1, "items": [], "next_offset": None}),
    ("get_scan_findings", "reports", {"scan_job_id": JOB}, {"schema_version": 1, "items": [], "next_offset": None}),
    ("get_scan_history", "reports", {}, {"schema_version": 1, "items": [], "next_offset": None}),
    ("get_antivirus_diagnostics", "diagnostics", {}, {"schema_version": 1, "database_ready": True, "active_scan": None,
        "supported_scan_modes": ["QUICK", "FULL", "DEEP", "CUSTOM"], "cache_policies": ["STANDARD", "FRESH", "ADAPTIVE"],
        "recovery_policy": "approved resume", "cache_statistics": None, "coverage_available": False}),
]

@pytest.mark.parametrize("action,scope,arguments,response", TOOLS)
def test_scan_tool_protocol_delivery_and_response_contract(env, action, scope, arguments, response):
    async def scenario(client):
        creds = env.pair(caps=(scope,), actions=(action,))
        args = {"device_id": creds["device_id"], "request_id": "scan-tool-contract-00001", **arguments}
        first = unpack(await call(client, env, action, args, token=env.token(scope="kotsafe:" + scope)))
        repeat = unpack(await call(client, env, action, args, token=env.token(scope="kotsafe:" + scope)))
        assert first["operation_id"] == repeat["operation_id"]
        command = env.store.poll(creds["device_id"], [scope], [action])["command"]
        assert command["action"] == action
        for key, value in arguments.items():
            assert command["parameters"][key] == value
        with pytest.raises(Denied, match="response contract"):
            env.store.finish(creds["device_id"], first["operation_id"], "SUCCEEDED", {"invented": True})
        env.store.finish(creds["device_id"], first["operation_id"], "SUCCEEDED", response)
        result = env.store.operation(env.principal(scopes=["kotsafe:" + scope]), first["operation_id"], 75)
        assert result["data"] == response
        stolen = await call(client, env, action, args, token=env.token("bob", scope="kotsafe:" + scope))
        assert stolen.json()["result"]["isError"]
    run(env, scenario)

@pytest.mark.parametrize("mode", ["QUICK", "FULL", "DEEP", "CUSTOM"])
def test_remote_modes_and_cache_policy_reach_android_unchanged(env, mode):
    async def scenario(client):
        creds = env.pair(caps=("scans",), actions=("start_scan",))
        config = {"applications": True, "split_apks": True, "storage_files": False} if mode == "CUSTOM" else {}
        args = {"device_id": creds["device_id"], "request_id": "scan-mode-delivery-0001", "scan_mode": mode,
                "scan_configuration": config, "cache_policy": "FRESH"}
        op = unpack(await call(client, env, "start_scan", args, token=env.token(scope="kotsafe:scans")))
        command = env.store.poll(creds["device_id"], ["scans"], ["start_scan"])["command"]
        assert command["operation_id"] == op["operation_id"]
        assert command["parameters"]["scan_mode"] == mode
        assert command["parameters"]["cache_policy"] == "FRESH"
        if mode == "CUSTOM":
            assert command["parameters"]["scan_configuration"]["storage_files"] is False
    run(env, scenario)

def test_old_start_scan_call_defaults_to_quick_and_acceptance_survives_original_deadline(env):
    async def scenario(client):
        creds = env.pair(caps=("scans",), actions=("start_scan",))
        op = unpack(await call(client, env, "start_scan", {"device_id": creds["device_id"], "request_id": "old-start-scan-000001"}, token=env.token(scope="kotsafe:scans")))
        cmd = env.store.poll(creds["device_id"], ["scans"], ["start_scan"])["command"]
        assert cmd["parameters"]["scan_mode"] == "QUICK"
        data = {"accepted": True, "acceptance_only": True, "scan_job_id": JOB, "scan_status": "QUEUED", "report_available": False}
        env.store.finish(creds["device_id"], op["operation_id"], "SUCCEEDED", data)
        env.now[0] += 65
        env.store.poll(creds["device_id"], ["scans"], ["start_scan"])
        detail = env.store.operation(env.principal(scopes=["kotsafe:scans"]), op["operation_id"], 75)
        assert detail["data"] == data
    run(env, scenario)

@pytest.mark.parametrize("action,extra", [
    ("start_scan", {"scan_mode": "invalid"}), ("start_scan", {"cache_policy": "IGNORE"}),
    ("start_scan", {"scan_mode": "FULL", "scan_configuration": {"applications": False}}),
    ("control_scan", {"scan_job_id": JOB, "command": "COMPLETE"}),
    ("get_scan_status", {"scan_job_id": "remote-invented"}),
    ("list_scan_jobs", {"limit": 21}), ("get_scan_history", {"offset": -1}),
    ("get_scan_findings", {"scan_job_id": JOB, "limit": True}),
])
def test_scan_invalid_scope_mode_controls_and_pages_rejected(env, action, extra):
    async def scenario(client):
        scope = ACTION_CAPABILITY[action]
        creds = env.pair(caps=(scope,), actions=(action,))
        resp = await call(client, env, action, {"device_id": creds["device_id"], "request_id": "invalid-scan-input-001", **extra}, token=env.token(scope="kotsafe:" + scope))
        value = resp.json()
        assert value.get("error") or value.get("result", {}).get("isError")
        assert env.store.poll(creds["device_id"], [scope], [action])["command"] is None
    run(env, scenario)

def test_complete_registry_and_android_advertisement_capacity(env):
    async def scenario(client):
        headers = {"Authorization": "Bearer " + env.token(scope=" ".join("kotsafe:" + cap for cap in set(ACTION_CAPABILITY.values()))),
                   "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
        response = await client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tools = response.json()["result"]["tools"]
        assert len(tools) == 38
        assert len({t["name"] for t in tools}) == 38
        assert len(ACTION_CAPABILITY) == len(get_args(Action)) == 35
        assert len(Poll(permissions=[], supported_actions=list(ACTION_CAPABILITY)).supported_actions) == 35
    run(env, scenario)

def test_exact_report_request_requires_reports_scope_and_retains_job_id(env):
    async def scenario(client):
        creds = env.pair(caps=("reports",), actions=("get_security_report",))
        args = {"device_id": creds["device_id"], "request_id": "exact-report-scope-0001", "scan_job_id": JOB}
        denied = await call(client, env, "get_security_report", args, token=env.token(scope="kotsafe:scans"))
        assert denied.json()["result"]["isError"]
        op = unpack(await call(client, env, "get_security_report", args, token=env.token(scope="kotsafe:reports")))
        cmd = env.store.poll(creds["device_id"], ["reports"], ["get_security_report"])["command"]
        assert cmd["operation_id"] == op["operation_id"]
        assert cmd["parameters"] == {"scan_job_id": JOB}
    run(env, scenario)
