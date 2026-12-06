import pytest
from pydantic import ValidationError
from kotsafe_mcp.contracts import Denied, Limited, Poll, Parameters
from test_protocol import run, call, unpack


def test_probe_requires_scopes_and_implemented_device_action(env):
    d = env.pair(caps=("exit_nodes",), actions=("list_exit_nodes",))
    p = env.principal(scopes=["kotsafe:exit_nodes"])
    with pytest.raises(Denied):
        env.store.submit(p, d["device_id"], "probe_exit_nodes", {}, "retry-key-00000001", 75, 120)
    env.store.poll(d["device_id"], ["exit_nodes"], ["probe_exit_nodes"])
    with pytest.raises(Denied):
        env.store.submit(env.principal(), d["device_id"], "probe_exit_nodes", {}, "retry-key-00000001", 75, 120)


def test_probe_budget_is_atomic_owner_checked_and_retry_safe(env):
    d = env.pair(caps=("exit_nodes",), actions=("probe_exit_nodes",))
    p = env.principal(scopes=["kotsafe:exit_nodes"])
    first = env.store.submit(p, d["device_id"], "probe_exit_nodes", {}, "retry-key-00000001", 75, 120)
    assert env.store.submit(p, d["device_id"], "probe_exit_nodes", {}, "retry-key-00000001", 75, 120) == first
    with pytest.raises(Limited):
        env.store.submit(p, d["device_id"], "probe_exit_nodes", {}, "retry-key-00000002", 75, 120)
    with pytest.raises(Denied):
        env.store.submit(env.principal("bob", ["kotsafe:exit_nodes"]), d["device_id"], "probe_exit_nodes", {}, "retry-key-00000003", 75, 120)


def test_recommendation_goals_and_full_agent_catalog_are_validated():
    assert Parameters(goal="gaming").for_action("recommend_exit_node") == {"goal": "gaming"}
    with pytest.raises(ValidationError): Parameters(goal="execute_shell")
    with pytest.raises(ValueError): Parameters(goal="gaming", enabled=True).for_action("recommend_exit_node")
    assert len(Poll(permissions=["exit_nodes"], supported_actions=[
        "get_device_status", "get_traffic_summary", "run_local_analysis", "get_security_report",
        "get_diagnostics", "list_exit_nodes", "set_firewall_state", "set_vpn_state", "start_scan",
        "probe_exit_nodes", "recommend_exit_node"]).supported_actions) == 11


def test_recommendation_protocol_cannot_override_owner_or_supply_probe_url(env):
    async def scenario(client):
        d = env.pair(caps=("exit_nodes",), actions=("recommend_exit_node", "probe_exit_nodes"))
        token = env.token(scope="kotsafe:exit_nodes")
        args = {"device_id": d["device_id"], "request_id": "retry-key-00000001", "goal": "gaming"}
        op = unpack(await call(client, env, "recommend_exit_node", args, token=token))
        delivery = env.store.poll(d["device_id"], ["exit_nodes"], ["recommend_exit_node", "probe_exit_nodes"])
        assert delivery["command"]["operation_id"] == op["operation_id"]
        assert delivery["command"]["parameters"] == {"goal": "gaming"}
        invalid = await call(client, env, "probe_exit_nodes", {"device_id": d["device_id"],
            "request_id": "retry-key-00000002", "url": "http://127.0.0.1/private"}, token=token)
        assert invalid.json()["error"]["code"] == -32602
        stolen = await call(client, env, "recommend_exit_node", args,
                            token=env.token("bob", scope="kotsafe:exit_nodes"))
        assert stolen.json()["result"]["isError"]
    run(env, scenario)
