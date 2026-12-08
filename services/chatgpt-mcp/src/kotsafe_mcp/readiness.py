"""Operator-only preflight. Never creates a database, provisions users or sends credentials."""
import argparse
from dataclasses import dataclass
import json
import socket
from urllib.parse import urlsplit

import httpx
import jwt

from .auth import DeviceIdentityVerifier, Verifier
from .config import Config
from .contracts import SCOPES


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str


def public_https(value):
    """Metadata URLs are configured by the operator, never supplied by MCP callers."""
    if not isinstance(value, str):
        return False
    try:
        u = urlsplit(value)
        return bool(u.scheme == "https" and u.hostname and not u.username and not u.password
                    and not u.fragment and not u.query and u.port in (None, 443))
    except ValueError:
        return False


def check_local(config, *, check_port=False):
    checks = []
    for name, factory in (("oauth_public_keys", lambda: Verifier(config, None)),
                          ("firebase_public_keys", lambda: DeviceIdentityVerifier(config))):
        try:
            factory()
            checks.append(Check(name, True, "Public RSA keys parsed; token validity is tested separately"))
        except (ValueError, TypeError, KeyError, AttributeError, jwt.PyJWTError):
            checks.append(Check(name, False, "Invalid public verification key set"))
    placeholders = (".example", ".test", "localhost")
    host = urlsplit(config.origin).hostname or ""
    issuer_host = urlsplit(config.issuer).hostname or ""
    real = not any(p in h for h in (host, issuer_host) for p in placeholders)
    real = real and not any(c == "registered-chatgpt-client-id" for c in config.client_ids)
    real = real and config.firebase_project != "your-existing-firebase-project"
    checks.append(Check("deployment_values", real, "Replace example domains, client IDs and Firebase project" if not real
                        else "Non-example deployment values present; ownership is not established by this check"))
    if check_port:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind(("127.0.0.1", config.listen_port))
                checks.append(Check("loopback_port", True, "Port currently available; allocation can change before startup"))
            except OSError:
                checks.append(Check("loopback_port", False, "Loopback port unavailable; preserve the existing listener"))
    return checks


def fetch_json(client, url):
    if not public_https(url):
        raise ValueError("HTTPS metadata URL required")
    with client.stream("GET", url, headers={"Accept": "application/json"}) as response:
        if response.status_code != 200:
            raise ValueError("Metadata response must be HTTP 200 without redirects")
        data = bytearray()
        for chunk in response.iter_bytes():
            data.extend(chunk)
            if len(data) > 65536:
                raise ValueError("Metadata response too large")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate metadata field")
                result[key] = value
            return result
        value = json.loads(data, object_pairs_hook=unique)
        if not isinstance(value, dict):
            raise ValueError("Metadata object required")
        return value


def validate_metadata(config, metadata):
    # A predefined OAuth client is supported; DCR/CIMD are not mandatory for this pilot.
    def string_list(name):
        value = metadata.get(name)
        return value if isinstance(value, list) and all(isinstance(x, str) for x in value) else []
    return [
        Check("oauth_issuer", metadata.get("issuer") == config.issuer, "Issuer must exactly match configured issuer"),
        Check("oauth_pkce", "S256" in string_list("code_challenge_methods_supported"), "PKCE S256 must be advertised"),
        Check("oauth_code_flow", "code" in string_list("response_types_supported"), "Authorization-code response must be supported"),
        Check("oauth_endpoints", all(public_https(metadata.get(k)) for k in
              ("authorization_endpoint", "token_endpoint", "jwks_uri")), "Authorization, token and JWKS endpoints must be HTTPS"),
        Check("oauth_scopes", bool(SCOPES.intersection(string_list("scopes_supported"))),
              "At least one reviewed KotSafe scope must be advertised; test each granted scope separately"),
    ]


def check_online(config, client, metadata_url=None):
    # OIDC discovery is the default. RFC 8414 providers may use an explicit reviewed URL.
    url = metadata_url or config.issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
        metadata = fetch_json(client, url)
        checks = validate_metadata(config, metadata)
        if not all(c.ok for c in checks):
            return checks
        live = fetch_json(client, metadata["jwks_uri"])
        entries = live.get("keys", [])
        if not isinstance(entries, list) or not 1 <= len(entries) <= 16:
            raise ValueError("Invalid remote key set")
        keys = {k["kid"]: (k.get("n"), k.get("e")) for k in entries
                if isinstance(k, dict) and k.get("kty") == "RSA" and isinstance(k.get("kid"), str)}
        matching = any(keys.get(k["kid"]) == (k["n"], k["e"]) for k in config.jwks["keys"])
        checks.append(Check("oauth_live_key_overlap", matching,
                            "At least one pinned public key must match the provider; rotate pins before signing-key changes"))
        return checks
    except (httpx.HTTPError, ValueError, TypeError, KeyError, RecursionError):
        # Never print remote response bodies or potentially sensitive exception strings.
        return [Check("oauth_discovery", False, "Cannot validate bounded HTTPS discovery and provider public keys")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true", help="Fetch public OAuth metadata and JWKS; sends no credentials")
    parser.add_argument("--metadata-url", help="Reviewed HTTPS discovery URL for a non-OIDC provider")
    parser.add_argument("--check-port", action="store_true", help="Check loopback port before starting the service")
    args = parser.parse_args()
    try:
        config = Config.from_env()
        checks = check_local(config, check_port=args.check_port)
        if args.online:
            with httpx.Client(timeout=10, follow_redirects=False, trust_env=False) as client:
                checks.extend(check_online(config, client, args.metadata_url))
    except (KeyError, ValueError, OSError, TypeError):
        checks = [Check("configuration", False, "Missing/invalid environment or public-key files; see deployment instructions")]
    for check in checks:
        print(("PASS" if check.ok else "FAIL") + " " + check.name + ": " + check.detail)
    print("Preflight does not prove OAuth login, device enforcement or ChatGPT installation.")
    raise SystemExit(0 if all(c.ok for c in checks) else 1)


if __name__ == "__main__":
    main()
