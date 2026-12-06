import asyncio
from dataclasses import replace
import json
import httpx
import pytest
from pydantic import ValidationError
from kotsafe_mcp.contracts import ProbeTokenRequest, Denied, Limited
from kotsafe_mcp.probe_provider import ProbeProvider
from kotsafe_mcp.server import create_server


def provider_config(env):
    return replace(env.config, cloudflare_account_id="a" * 32, cloudflare_api_token="private-api-credential")


def test_fixed_provider_issues_byte_limited_ip_restricted_token_without_leaking_api_key(env):
    config = provider_config(env)
    calls = []
    def respond(request):
        calls.append(request)
        assert str(request.url) == "https://api.cloudflare.com/client/v4/accounts/" + "a"*32 + "/networkquality/token"
        assert request.headers["Authorization"] == "Bearer private-api-credential"
        assert json.loads(request.content) == {"bytes": 131072, "eyeball_id": "b"*32, "source_ips": ["8.8.8.8"]}
        return httpx.Response(200, json={"success": True, "result": {"token": "short-lived-measurement-token"}})
    provider = ProbeProvider(config, httpx.MockTransport(respond))
    result = asyncio.run(provider.issue("b"*32, "8.8.8.8"))
    assert result["budget_bytes"] == 131072 and result["expires_in"] == 600
    assert result["measurement_token"] == "short-lived-measurement-token"
    assert "private-api-credential" not in json.dumps(result)
    assert "private-api-credential" not in repr(config)
    assert len(calls) == 1


@pytest.mark.parametrize("ip", ["127.0.0.1", "192.168.1.1", "::1", "https://evil.example", "8.8.8.8/0"])
def test_probe_token_rejects_non_global_or_non_literal_exit_addresses(ip):
    with pytest.raises(ValidationError): ProbeTokenRequest(operation_id="operation", exit_ip=ip)


def test_token_admission_requires_running_owned_authorized_probe_and_is_single_use(env):
    d = env.pair(caps=("exit_nodes",), actions=("probe_exit_nodes",))
    other = env.pair("bob", caps=("exit_nodes",), actions=("probe_exit_nodes",))
    p = env.principal(scopes=["kotsafe:exit_nodes"])
    op = env.store.submit(p, d["device_id"], "probe_exit_nodes", {}, "retry-key-00000001", 75, 120)
    with pytest.raises(Denied): env.store.claim_probe_token(d["device_id"], op["operation_id"])
    env.store.poll(d["device_id"], ["exit_nodes"], ["probe_exit_nodes"])
    with pytest.raises(Denied): env.store.claim_probe_token(other["device_id"], op["operation_id"])
    env.store.claim_probe_token(d["device_id"], op["operation_id"])
    with pytest.raises(Limited): env.store.claim_probe_token(d["device_id"], op["operation_id"])


def test_daily_provider_budget_is_atomic_and_pruning_cannot_reset_current_day(env):
    d = env.pair(caps=("exit_nodes",), actions=("probe_exit_nodes",))
    op = env.store.submit(env.principal(scopes=["kotsafe:exit_nodes"]), d["device_id"],
        "probe_exit_nodes", {}, "retry-key-00000001", 75, 120)
    env.store.poll(d["device_id"], ["exit_nodes"], ["probe_exit_nodes"])
    env.store.db.execute("INSERT INTO daily_probe_budgets VALUES('global',?,1000)", (env.now[0]//86400,))
    env.store.prune()
    with pytest.raises(Limited): env.store.claim_probe_token(d["device_id"], op["operation_id"])
    assert env.store.db.execute("SELECT count(*) FROM probe_token_issuance").fetchone()[0] == 0


@pytest.mark.parametrize("status,body", [(302,b""), (401,b"private-provider-error"),
    (200,b'{"success":true,"result":{"token":"bad\\r\\nheader"}}'), (200,b"x"*20000)])
def test_provider_errors_redirects_and_large_responses_are_not_forwarded(env, status, body):
    provider = ProbeProvider(provider_config(env), httpx.MockTransport(lambda request: httpx.Response(status, content=body)))
    with pytest.raises(Denied) as error: asyncio.run(provider.issue("b"*32, "8.8.8.8"))
    assert "private-provider-error" not in str(error.value)
    assert "private-api-credential" not in str(error.value)


def test_private_agent_token_flow_does_not_put_measurement_credential_in_mcp_result(env):
    async def scenario():
        config = provider_config(env)
        provider = ProbeProvider(config, httpx.MockTransport(lambda request: httpx.Response(200,
            json={"success": True, "result": {"token": "short-lived-measurement-token"}})))
        _, app = create_server(config, env.store, provider)
        d = env.pair(caps=("exit_nodes",), actions=("probe_exit_nodes",))
        op = env.store.submit(env.principal(scopes=["kotsafe:exit_nodes"]), d["device_id"],
            "probe_exit_nodes", {}, "retry-key-00000001", 75, 120)
        env.store.poll(d["device_id"], ["exit_nodes"], ["probe_exit_nodes"])
        async with app.app.router.lifespan_context(app.app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=config.origin) as client:
                request = {"operation_id": op["operation_id"], "exit_ip": "8.8.8.8"}
                assert (await client.post("/agent/probe-token", json=request)).status_code == 403
                response = await client.post("/agent/probe-token", json=request,
                    headers={"Authorization": "Bearer " + d["device_token"]})
                assert response.status_code == 200
                assert response.json()["measurement_token"] == "short-lived-measurement-token"
                assert "private-api-credential" not in response.text
                replay = await client.post("/agent/probe-token", json=request,
                    headers={"Authorization": "Bearer " + d["device_token"]})
                assert replay.status_code == 429
                operation = env.store.operation(env.principal(scopes=["kotsafe:exit_nodes"]), op["operation_id"], 75)
                assert "measurement_token" not in json.dumps(operation)
    asyncio.run(scenario())
