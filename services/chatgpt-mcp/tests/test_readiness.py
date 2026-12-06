from dataclasses import replace
import json
import socket

import httpx
import pytest

from kotsafe_mcp.readiness import check_local, check_online, fetch_json, public_https


def metadata(env):
    return dict(issuer=env.config.issuer, code_challenge_methods_supported=["S256"],
                response_types_supported=["code"], scopes_supported=["kotsafe:status"],
                authorization_endpoint="https://auth.example.test/authorize",
                token_endpoint="https://auth.example.test/token", jwks_uri="https://auth.example.test/keys")


def client_for(env, doc=None, keys=None):
    def respond(request):
        assert not request.headers.get("authorization")
        assert not request.headers.get("cookie")
        if request.url.path == "/keys":
            return httpx.Response(200, json=keys if keys is not None else env.config.jwks)
        return httpx.Response(200, json=doc if doc is not None else metadata(env))
    return httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=False)


def test_public_key_and_port_preflight_does_not_create_database(env, tmp_path):
    config = replace(env.config, database=str(tmp_path / "never-created.sqlite3"))
    checks = check_local(config)
    assert all(c.ok for c in checks if c.name.endswith("public_keys"))
    assert not next(c.ok for c in checks if c.name == "deployment_values")
    assert not (tmp_path / "never-created.sqlite3").exists()


def test_live_provider_overlap_and_pkce(env):
    with client_for(env) as client:
        assert all(c.ok for c in check_online(env.config, client))


@pytest.mark.parametrize("changes", [
    {"issuer": "https://other.example.test"}, {"code_challenge_methods_supported": ["plain"]},
    {"response_types_supported": ["token"]}, {"token_endpoint": "http://insecure.example/token"},
    {"scopes_supported": ["unrelated"]}, {"scopes_supported": None},
    {"code_challenge_methods_supported": "not-S256"}, {"response_types_supported": "not-code"},
])
def test_invalid_provider_metadata_fails(env, changes):
    doc = metadata(env)
    doc.update(changes)
    with client_for(env, doc) as client:
        assert not all(c.ok for c in check_online(env.config, client))


def test_provider_key_change_requires_pin_rotation(env):
    wrong = json.loads(json.dumps(env.config.jwks))
    wrong["keys"][0]["n"] = "different-key"
    with client_for(env, keys=wrong) as client:
        checks = check_online(env.config, client)
    assert not next(c.ok for c in checks if c.name == "oauth_live_key_overlap")


@pytest.mark.parametrize("value", ["http://host/keys", "https://user:secret@host/keys", "https://host:8443/keys",
                                 "https://host/keys?token=secret", "https://host/keys#fragment", None])
def test_metadata_urls_cannot_contain_credentials(value):
    assert not public_https(value)


@pytest.mark.parametrize("response", [httpx.Response(302, headers={"Location": "https://other.example/keys"}),
    httpx.Response(200, content=b"x" * 65537), httpx.Response(200, content=b'{"issuer":"a","issuer":"b"}')])
def test_redirects_oversized_and_duplicate_metadata_are_rejected(response):
    with httpx.Client(transport=httpx.MockTransport(lambda _: response)) as client:
        with pytest.raises(ValueError):
            fetch_json(client, "https://auth.example.test/keys")


def test_occupied_port_is_reported_without_disturbing_listener(env):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        config = replace(env.config, listen_port=listener.getsockname()[1])
        checks = check_local(config, check_port=True)
        assert not next(c.ok for c in checks if c.name == "loopback_port")
        assert listener.fileno() != -1


@pytest.mark.parametrize("port", [22, 0, 65536, True, "8797"])
def test_invalid_listen_ports_fail(env, port):
    with pytest.raises(ValueError):
        replace(env.config, listen_port=port)
