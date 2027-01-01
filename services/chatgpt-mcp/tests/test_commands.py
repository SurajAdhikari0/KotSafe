import json
import pytest
from kotsafe_mcp.contracts import Denied, Limited
from kotsafe_mcp.store import Store


def submit(env, device, **kwargs):
    options = dict(principal=env.principal(), device=device, action="get_device_status", arguments={},
                   idem="retry-key-00000001", freshness=75, ttl=120)
    options.update(kwargs)
    return env.store.submit(**options)


def test_enrollment_is_single_use_and_expires(env):
    pair = env.store.pair("alice", "Phone", {"status"})
    env.store.enroll(pair["pairing_code"], "firebase-alice")
    with pytest.raises(Denied): env.store.enroll(pair["pairing_code"], "firebase-alice")
    other = env.store.pair("alice", "Other", {"status"})
    env.now[0] += 301
    with pytest.raises(Denied): env.store.enroll(other["pairing_code"], "firebase-alice")


def test_device_secret_is_hashed_at_rest_and_not_a_user_bearer(env):
    d = env.pair()
    row = env.store.db.execute("SELECT token,bootstrap FROM devices WHERE id=?", (d["device_id"],)).fetchone()
    assert row[0] != d["device_token"] and len(row[0]) == 64 and row[1] is None
    assert env.store.device_token(d["device_token"])["owner"] == "alice"


def test_ownership_scope_local_permission_and_capability_are_all_required(env):
    d = env.pair()
    with pytest.raises(Denied): submit(env, d["device_id"], principal=env.principal("bob"))
    with pytest.raises(Denied): submit(env, d["device_id"], principal=env.principal(scopes=[]))
    with pytest.raises(Denied): submit(env, d["device_id"], action="set_firewall_state", arguments={"enabled": True})
    env.store.poll(d["device_id"], [], ["get_device_status"])
    with pytest.raises(Denied): submit(env, d["device_id"])


def test_operator_grant_cannot_be_expanded_by_agent(env):
    d = env.pair()
    env.store.poll(d["device_id"], ["status", "firewall"], ["set_firewall_state"])
    with pytest.raises(Denied):
        submit(env, d["device_id"], action="set_firewall_state", arguments={"enabled": True},
               principal=env.principal(scopes=["kotsafe:firewall"]))


def test_idempotency_and_conflicting_parameters(env):
    d = env.pair(caps=("firewall",), actions=("set_firewall_state",))
    p = env.principal(scopes=["kotsafe:firewall"])
    op = submit(env, d["device_id"], action="set_firewall_state", arguments={"enabled": True}, principal=p)
    assert submit(env, d["device_id"], action="set_firewall_state", arguments={"enabled": True}, principal=p) == op
    with pytest.raises(Denied): submit(env, d["device_id"], action="set_firewall_state", arguments={"enabled": False}, principal=p)


def test_command_is_not_redelivered_after_ack_loss(env):
    d = env.pair(); op = submit(env, d["device_id"])
    first = env.store.poll(d["device_id"], ["status"], ["get_device_status"])
    assert first["command"]["operation_id"] == op["operation_id"]
    assert env.store.poll(d["device_id"], ["status"], ["get_device_status"])["command"] is None
    env.now[0] += 121
    env.store.poll(d["device_id"], ["status"], ["get_device_status"])
    assert env.store.operation(env.principal(), op["operation_id"], 75)["status"] == "UNKNOWN"


def test_wrong_device_cannot_complete_operation(env):
    d, other = env.pair(), env.pair()
    op = submit(env, d["device_id"])
    env.store.poll(d["device_id"], ["status"], ["get_device_status"])
    with pytest.raises(Denied): env.store.finish(other["device_id"], op["operation_id"], "SUCCEEDED", {})
    env.store.finish(d["device_id"], op["operation_id"], "SUCCEEDED", {"vpn_capture_active": True})
    assert env.store.operation(env.principal(), op["operation_id"], 75)["data"]["vpn_capture_active"]
    with pytest.raises(Denied): env.store.operation(env.principal("bob"), op["operation_id"], 75)
    with pytest.raises(Denied): env.store.finish(d["device_id"], op["operation_id"], "SUCCEEDED", {})


def test_revocation_before_dispatch_and_after_result(env):
    d = env.pair(); op = submit(env, d["device_id"])
    env.store.revoke_token("token-alice", env.now[0] + 600)
    assert env.store.poll(d["device_id"], ["status"], ["get_device_status"])["command"] is None
    with pytest.raises(Denied): env.store.operation(env.principal(), op["operation_id"], 75)


def test_stale_device_and_disabled_local_permission_hide_stored_result(env):
    d = env.pair(); op = submit(env, d["device_id"])
    env.store.poll(d["device_id"], ["status"], ["get_device_status"])
    env.store.finish(d["device_id"], op["operation_id"], "SUCCEEDED", {"value": 1})
    env.now[0] += 76
    with pytest.raises(Denied): env.store.operation(env.principal(), op["operation_id"], 75)
    env.store.poll(d["device_id"], [], ["get_device_status"])
    with pytest.raises(Denied): env.store.operation(env.principal(), op["operation_id"], 75)


def test_analysis_evidence_requires_its_own_scopes_and_grants(env):
    d = env.pair(caps=("local_ai", "status", "reports"), actions=("run_local_analysis",))
    p = env.principal(scopes=["kotsafe:local_ai", "kotsafe:status"])
    op = submit(env, d["device_id"], principal=p, action="run_local_analysis", arguments={"question": "Check health"})
    again = submit(env, d["device_id"], principal=p, action="run_local_analysis", arguments={"question": "Check health"})
    assert again == op
    command = env.store.poll(d["device_id"], ["local_ai", "status", "reports"], ["run_local_analysis"])["command"]
    assert command["parameters"]["evidence_capabilities"] == ["status"]
    env.store.finish(d["device_id"], op["operation_id"], "SUCCEEDED", {"evidence_capabilities": ["status"], "findings": []})
    with pytest.raises(Denied):
        env.store.operation(env.principal(scopes=["kotsafe:local_ai"]), op["operation_id"], 75)


def test_queue_result_and_request_budgets(env):
    d = env.pair()
    for i in range(4): submit(env, d["device_id"], idem=f"retry-key-{i:08d}")
    with pytest.raises(Limited): submit(env, d["device_id"], idem="retry-key-00000005")
    command = env.store.poll(d["device_id"], ["status"], ["get_device_status"])["command"]
    with pytest.raises(Limited): env.store.finish(d["device_id"], command["operation_id"], "SUCCEEDED", {"text": "x" * 20000})
    env.store.budget("test", 1)
    with pytest.raises(Limited): env.store.budget("test", 1)


def test_device_revocation_and_database_restart(env):
    d = env.pair(); op = submit(env, d["device_id"])
    other = Store(env.config.database, clock=lambda: env.now[0])
    try:
        assert other.operation(env.principal(), op["operation_id"], 75)["status"] == "QUEUED"
        other.disconnect(d["device_id"])
        with pytest.raises(Denied): other.device_token(d["device_token"])
        with pytest.raises(Denied): other.operation(env.principal(), op["operation_id"], 75)
    finally: other.close()


def test_permission_map_matches_android_and_all_declared_actions():
    import re
    from pathlib import Path
    from typing import get_args
    from kotsafe_mcp.contracts import ACTION_CAPABILITY, Action
    from kotsafe_mcp.server import TOOL_ARGUMENTS

    project = Path(__file__).resolve().parents[3]
    agent = project / "app/src/main/java/com/kotsafe/security/ai/ChatGptDeviceAgent.java"
    android_permissions = re.findall(r'ACTIONS\.put\("(\w+)", Capability\.(\w+)\)', agent.read_text())
    assert ACTION_CAPABILITY == {name: scope.lower() for name, scope in android_permissions}
    assert set(ACTION_CAPABILITY) == set(get_args(Action))
    assert set(ACTION_CAPABILITY) <= TOOL_ARGUMENTS.keys()


def test_each_action_requires_its_scope_and_device_permission(env):
    from kotsafe_mcp.contracts import ACTION_CAPABILITY, CAPABILITIES
    for action, capability in ACTION_CAPABILITY.items():
        device = env.pair(caps=(capability,), actions=(action,))["device_id"]
        missing = sorted(CAPABILITIES - {capability})
        with pytest.raises(Denied, match="OAuth scope"):
            submit(env, device, action=action, principal=env.principal(
                scopes=["kotsafe:" + other for other in missing]))
        principal = env.principal(scopes=["kotsafe:" + capability])
        env.store.poll(device, missing, [action])
        with pytest.raises(Denied):
            submit(env, device, action=action, principal=principal)
        env.store.poll(device, [capability], [action])
        assert submit(env, device, action=action, principal=principal)["status"] == "QUEUED"


def test_old_mismatched_scope_cannot_deliver_or_return_data(env):
    device = env.pair(caps=("reports", "diagnostics"), actions=("get_security_report",))["device_id"]
    principal = env.principal(scopes=["kotsafe:reports", "kotsafe:diagnostics"])
    op = submit(env, device, action="get_security_report", principal=principal)["operation_id"]
    env.store.db.execute("UPDATE operations SET scope=? WHERE id=?", ("kotsafe:diagnostics", op))
    assert env.store.poll(device, ["reports", "diagnostics"], ["get_security_report"])["command"] is None
    with pytest.raises(Denied):
        env.store.operation(principal, op, 75)
