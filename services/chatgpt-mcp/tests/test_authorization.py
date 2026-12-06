import asyncio
import time
import pytest
from kotsafe_mcp.config import Config


def verify(env, token):
    return asyncio.run(env.verifier.verify_token(token))


def test_valid_signed_token_is_bound_to_subject_resource_and_scope(env):
    token = verify(env, env.token())
    assert token.subject == "alice"
    assert token.resource == env.config.resource
    assert "kotsafe:status" in token.scopes


@pytest.mark.parametrize("overrides", [
    {"aud": "https://another.example/mcp"}, {"iss": "https://untrusted.example"},
    {"exp": int(time.time()) - 60}, {"iat": int(time.time()) + 60},
    {"azp": "untrusted-client"}, {"scope": "unrelated:admin"}, {"jti": ""},
    {"exp": int(time.time()) + 7200}, {"sub": "unknown-owner"},
])
def test_rejects_invalid_authorization(env, overrides):
    assert verify(env, env.token(**overrides)) is None


def test_tampered_and_opaque_device_tokens_are_not_oauth_tokens(env):
    token = env.token()
    parts = token.split(".")
    parts[1] = "eyJzdWIiOiJib2IifQ"
    assert verify(env, ".".join(parts)) is None
    assert verify(env, "x" * 43) is None
    assert verify(env, "x" * 9000) is None


def test_live_owner_and_token_revocation(env):
    token = env.token()
    env.store.revoke_token("token-alice", env.now[0] + 600)
    assert verify(env, token) is None
    env.store.set_owner("bob", False)
    assert verify(env, env.token("bob")) is None


@pytest.mark.parametrize("origin", ["http://example.test", "https://example.test/path", "https://u:p@example.test", "https://example.test?x=1"])
def test_rejects_insecure_or_ambiguous_origins(env, origin):
    with pytest.raises(ValueError):
        Config(origin, env.config.issuer, env.config.jwks, env.config.client_ids, ":memory:",
               env.config.firebase_project, env.config.firebase_jwks)
