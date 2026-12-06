from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from urllib.parse import urlsplit


def https_origin(value: str) -> str:
    u = urlsplit(value)
    if (u.scheme != "https" or not u.hostname or u.username or u.password
            or u.query or u.fragment or u.path not in ("", "/") or u.port not in (None, 443)):
        raise ValueError("Configure a canonical HTTPS origin, without a path or credentials")
    return value.rstrip("/")


@dataclass(frozen=True)
class Config:
    origin: str
    issuer: str
    jwks: dict
    client_ids: frozenset[str]
    database: str
    firebase_project: str
    firebase_jwks: dict
    agent_freshness: int = 75
    command_ttl: int = 120
    cloudflare_account_id: str = ""
    cloudflare_api_token: str = field(default="", repr=False)
    listen_port: int = 8797

    def __post_init__(self):
        https_origin(self.origin)
        if type(self.listen_port) is not int or not 1024 <= self.listen_port <= 65535:
            raise ValueError("MCP loopback port must be an integer between 1024 and 65535")
        u = urlsplit(self.issuer)
        if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
            raise ValueError("OAuth issuer must be a trusted HTTPS URL")
        if not self.client_ids or not self.jwks.get("keys"):
            raise ValueError("Explicit OAuth client IDs and a public JWKS file are required")
        if len(self.jwks["keys"]) > 16:
            raise ValueError("JWKS is too large")
        for key in self.jwks["keys"]:
            if key.get("kty") != "RSA" or "d" in key or "k" in key:
                raise ValueError("Only public RSA verification keys are accepted")
        import re
        if self.cloudflare_account_id or self.cloudflare_api_token:
            if (not re.fullmatch(r"[a-f0-9]{32}", self.cloudflare_account_id)
                    or not 1 <= len(self.cloudflare_api_token) <= 8192
                    or any(c in self.cloudflare_api_token for c in "\r\n")):
                raise ValueError("Configure a Cloudflare account ID and private API token together")
        if not re.fullmatch(r"[a-z][a-z0-9-]{4,62}", self.firebase_project) or not self.firebase_jwks.get("keys"):
            raise ValueError("Configure the Firebase project and its pinned public verification JWKS")
        if len(self.firebase_jwks["keys"]) > 16 or any(
            key.get("kty") != "RSA" or "d" in key or "k" in key for key in self.firebase_jwks["keys"]):
            raise ValueError("Invalid Firebase public verification keys")
        if not 15 <= self.agent_freshness <= 120 or not 30 <= self.command_ttl <= 300:
            raise ValueError("Invalid freshness or command lifetime")

    @property
    def resource(self):
        return self.origin + "/mcp"

    @classmethod
    def from_env(cls):
        return cls(
            origin=https_origin(os.environ["KOTSAFE_MCP_ORIGIN"]),
            issuer=os.environ["KOTSAFE_OAUTH_ISSUER"],
            jwks=json.loads(Path(os.environ["KOTSAFE_OAUTH_JWKS_FILE"]).read_text()),
            client_ids=frozenset(x.strip() for x in os.environ["KOTSAFE_OAUTH_CLIENT_IDS"].split(",") if x.strip()),
            database=os.environ.get("KOTSAFE_MCP_DATABASE", "/var/lib/kotsafe-mcp/state.sqlite3"),
            firebase_project=os.environ["KOTSAFE_FIREBASE_PROJECT"],
            firebase_jwks=json.loads(Path(os.environ["KOTSAFE_FIREBASE_JWKS_FILE"]).read_text()),
            cloudflare_account_id=os.environ.get("KOTSAFE_CLOUDFLARE_ACCOUNT_ID", ""),
            cloudflare_api_token=os.environ.get("KOTSAFE_CLOUDFLARE_API_TOKEN", ""),
            listen_port=int(os.environ.get("KOTSAFE_MCP_PORT", "8797")),
        )
