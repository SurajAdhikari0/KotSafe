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
    authorization_endpoint: str = ""
    token_endpoint: str = ""
    connect_client_id: str = ""
    oauth_private_key_pem: bytes = field(default=b"", repr=False)
    firebase_web_api_key: str = ""
    firebase_auth_domain: str = ""
    admin_subjects: frozenset[str] = frozenset()
    external_issuer: str = ""
    external_jwks: dict | None = None
    external_introspect_url: str = ""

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
        if self.connect_client_id and self.connect_client_id not in self.client_ids:
            raise ValueError("Connect client ID must be in configured OAuth client IDs")
        for endpoint in (self.authorization_endpoint, self.token_endpoint):
            if endpoint:
                eu = urlsplit(endpoint)
                if (eu.scheme != "https" or eu.hostname != u.hostname or eu.username
                        or eu.password or eu.query or eu.fragment):
                    raise ValueError("OAuth endpoints must use the configured HTTPS issuer host")
        if self.external_issuer or self.external_jwks is not None or self.external_introspect_url:
            xu = urlsplit(self.external_issuer)
            if (xu.scheme != "https" or not xu.hostname or xu.username or xu.password
                    or xu.query or xu.fragment):
                raise ValueError("External OAuth issuer must be a trusted HTTPS URL")
            if not self.external_jwks or not self.external_jwks.get("keys"):
                raise ValueError("External OAuth issuer requires a pinned public JWKS")
            if len(self.external_jwks["keys"]) > 16 or any(
                key.get("kty") != "RSA" or "d" in key or "k" in key
                for key in self.external_jwks["keys"]
            ):
                raise ValueError("Invalid external OAuth public verification keys")
            if self.external_introspect_url:
                iu = urlsplit(self.external_introspect_url)
                if (iu.scheme != "https" or iu.hostname != xu.hostname or iu.username
                        or iu.password or iu.query or iu.fragment):
                    raise ValueError("External introspection URL must use the external issuer host")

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
            authorization_endpoint=os.environ.get("KOTSAFE_OAUTH_AUTHORIZATION_ENDPOINT", ""),
            token_endpoint=os.environ.get("KOTSAFE_OAUTH_TOKEN_ENDPOINT", ""),
            connect_client_id=os.environ.get("KOTSAFE_CONNECT_CLIENT_ID", ""),
            oauth_private_key_pem=(
                Path(os.environ["KOTSAFE_OAUTH_PRIVATE_KEY_FILE"]).read_bytes()
                if os.environ.get("KOTSAFE_OAUTH_PRIVATE_KEY_FILE") else b""
            ),
            firebase_web_api_key=os.environ.get("KOTSAFE_FIREBASE_WEB_API_KEY", ""),
            firebase_auth_domain=os.environ.get("KOTSAFE_FIREBASE_AUTH_DOMAIN", ""),
            admin_subjects=frozenset(
                x.strip() for x in os.environ.get("KOTSAFE_ADMIN_UIDS", "").split(",") if x.strip()
            ),
            external_issuer=os.environ.get("KOTSAFE_EXTERNAL_OAUTH_ISSUER", "").rstrip("/"),
            external_jwks=(
                json.loads(Path(os.environ["KOTSAFE_EXTERNAL_OAUTH_JWKS_FILE"]).read_text())
                if os.environ.get("KOTSAFE_EXTERNAL_OAUTH_JWKS_FILE") else None
            ),
            external_introspect_url=os.environ.get("KOTSAFE_EXTERNAL_OAUTH_INTROSPECT_URL", ""),
        )
