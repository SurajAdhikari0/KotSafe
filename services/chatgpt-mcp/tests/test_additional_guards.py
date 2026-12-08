import asyncio
import jwt
import pytest
from pydantic import ValidationError
from kotsafe_mcp.contracts import Result, Denied
from kotsafe_mcp.server import strict_json
from kotsafe_mcp.auth import DeviceIdentityVerifier


def test_unsigned_algorithm_and_embedded_key_url_do_not_select_a_key(env):
    unsigned = jwt.encode({"sub": "alice"}, key="", algorithm="none")
    assert asyncio.run(env.verifier.verify_token(unsigned)) is None
    claims = jwt.decode(env.token(), options={"verify_signature": False})
    token = jwt.encode(claims, env.key, algorithm="RS256", headers={"kid": "unknown", "jku": "http://127.0.0.1/private"})
    assert asyncio.run(env.verifier.verify_token(token)) is None


@pytest.mark.parametrize("value", ["status", [{}], ["unknown"], ["status"] * 16])
def test_malformed_result_evidence_is_rejected(value):
    with pytest.raises(ValidationError):
        Result(operation_id="operation", status="SUCCEEDED", data={"evidence_capabilities": value})


def test_permission_revoked_between_queue_and_dispatch(env):
    d = env.pair()
    op = env.store.submit(env.principal(), d["device_id"], "get_device_status", {}, "retry-key-00000001", 75, 120)
    response = env.store.poll(d["device_id"], [], ["get_device_status"])
    assert response["command"] is None
    assert env.store.db.execute("SELECT status FROM operations WHERE id=?", (op["operation_id"],)).fetchone()[0] == "REJECTED"


def test_expired_delivery_is_never_executed_and_late_result_rejected(env):
    d = env.pair()
    op = env.store.submit(env.principal(), d["device_id"], "get_device_status", {}, "retry-key-00000001", 75, 30)
    env.now[0] += 31
    assert env.store.poll(d["device_id"], ["status"], ["get_device_status"])["command"] is None
    assert env.store.operation(env.principal(), op["operation_id"], 75)["status"] == "EXPIRED"
    with pytest.raises(Denied): env.store.finish(d["device_id"], op["operation_id"], "SUCCEEDED", {})


def test_pairing_code_cannot_bind_a_device_to_another_users_account(env):
    pair = env.store.pair("alice", "Phone", {"status"})
    with pytest.raises(Denied): env.store.enroll(pair["pairing_code"], "firebase-bob")
    # A failed account match does not consume the legitimate owner's code.
    assert env.store.enroll(pair["pairing_code"], "firebase-alice")["device_id"] == pair["device_id"]


@pytest.mark.parametrize("overrides", [
    {"aud": "another-project"}, {"iss": "https://untrusted.example"},
    {"firebase": {"sign_in_provider": "anonymous"}},
    {"firebase": {"sign_in_provider": "password"}, "email_verified": False},
])
def test_device_enrollment_rejects_wrong_project_and_unverified_identity(env, overrides):
    verifier = DeviceIdentityVerifier(env.config)
    assert verifier.verify(env.firebase_token(**overrides)) is None


def test_signed_firebase_identity_is_separate_from_oauth_access(env):
    verifier = DeviceIdentityVerifier(env.config)
    assert verifier.verify(env.firebase_token()) == "firebase-alice"
    assert verifier.verify(env.token()) is None
    assert asyncio.run(env.verifier.verify_token(env.firebase_token())) is None


def test_rebinding_account_revokes_previously_paired_devices(env):
    d = env.pair()
    env.store.set_owner("alice", True, "firebase-new-account")
    with pytest.raises(Denied): env.store.device_token(d["device_token"])
