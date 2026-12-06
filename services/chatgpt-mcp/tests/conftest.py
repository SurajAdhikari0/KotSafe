import json
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

from kotsafe_mcp.config import Config
from kotsafe_mcp.store import Store
from kotsafe_mcp.auth import Verifier


@pytest.fixture
def env(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="test-key", alg="RS256")
    config = Config("https://mcp.example.test", "https://auth.example.test/realm", {"keys": [jwk]},
                    frozenset({"chatgpt"}), str(tmp_path / "state.sqlite3"), "kotsafe-test", {"keys": [jwk]})
    now = [int(time.time())]
    store = Store(config.database, clock=lambda: now[0])
    store.set_owner("alice", True, "firebase-alice")
    store.set_owner("bob", True, "firebase-bob")
    def token(sub="alice", **overrides):
        claims = dict(iss=config.issuer, aud=config.resource, sub=sub, iat=int(time.time()) - 1,
                      exp=int(time.time()) + 600, jti="token-" + sub, azp="chatgpt",
                      scope="kotsafe:status kotsafe:traffic kotsafe:firewall kotsafe:local_ai kotsafe:reports")
        claims.update(overrides)
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test-key"})
    def pair(owner="alice", caps=("status",), actions=("get_device_status",)):
        enrollment = store.pair(owner, "Phone", set(caps))
        credentials = store.enroll(enrollment["pairing_code"], "firebase-" + owner)
        store.poll(credentials["device_id"], list(caps), list(actions))
        return credentials
    def principal(sub="alice", scopes=("kotsafe:status",)):
        return SimpleNamespace(subject=sub, scopes=list(scopes), expires_at=now[0] + 600,
                               claims={"jti": "token-" + sub})
    def firebase_token(sub="firebase-alice", **overrides):
        claims = dict(iss="https://securetoken.google.com/" + config.firebase_project,
            aud=config.firebase_project, sub=sub, iat=int(time.time()) - 1, exp=int(time.time()) + 600,
            auth_time=int(time.time()) - 10, firebase={"sign_in_provider": "google.com"})
        claims.update(overrides)
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test-key"})
    yield SimpleNamespace(config=config, store=store, token=token, pair=pair, principal=principal,
                          verifier=Verifier(config, store), now=now, key=key, firebase_token=firebase_token)
    store.close()
