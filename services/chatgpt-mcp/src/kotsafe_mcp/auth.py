import httpx
import jwt
from jwt import PyJWK
from mcp.server.auth.provider import AccessToken

from .contracts import SCOPES


def _parse_rs256_jwks(jwks: dict, min_bits: int, label: str) -> dict:
    keys = {}
    for entry in jwks["keys"]:
        kid = entry.get("kid")
        if (not isinstance(kid, str) or not kid or kid in keys
                or entry.get("alg", "RS256") != "RS256" or entry.get("use", "sig") != "sig"):
            raise ValueError(f"Invalid {label} verification key")
        parsed = PyJWK.from_dict(entry, algorithm="RS256").key
        if parsed.key_size < min_bits:
            raise ValueError(f"{label} verification keys must be at least {min_bits} bits")
        keys[kid] = parsed
    return keys


class Verifier:
    """Pinned issuer/audience/client/algorithm; token-provided key URLs are ignored."""
    def __init__(self, config, store, introspect_checker=None):
        self.config, self.store = config, store
        self.keys = _parse_rs256_jwks(config.jwks, 2048, "OAuth")
        self.external_keys = (
            _parse_rs256_jwks(config.external_jwks, 2048, "External OAuth")
            if getattr(config, "external_jwks", None) else {}
        )
        self.introspect_checker = introspect_checker

    def verify_id_token(self, token: str, expected_client_id: str, expected_nonce: str) -> str | None:
        """Verify an OIDC ID token issued by the pinned provider for a specific PKCE link session."""
        if not isinstance(token, str) or len(token) > 16384 or not expected_nonce:
            return None
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or header.get("crit"):
                return None
            key = self.keys.get(header.get("kid"))
            if key is None:
                return None
            claims = jwt.decode(
                token, key, algorithms=["RS256"], audience=expected_client_id,
                issuer=self.config.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]})
            sub, nonce = claims["sub"], claims["nonce"]
            if (not isinstance(sub, str) or not 1 <= len(sub) <= 256
                    or not isinstance(nonce, str) or nonce != expected_nonce
                    or type(claims["exp"]) is not int or type(claims["iat"]) is not int
                    or claims["exp"] - claims["iat"] > 86400):
                return None
            return sub
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            return None

    async def _check_external_active(self, token: str, sub: str, client_id: str) -> bool:
        if self.introspect_checker is not None:
            return bool(await self.introspect_checker(token, sub, client_id))
        url = getattr(self.config, "external_introspect_url", "")
        if not url:
            return True
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as http:
                resp = await http.post(url, data={"token": token})
            if resp.status_code != 200:
                return False
            data = resp.json()
            return (
                data.get("active") is True
                and data.get("sub") == sub
                and data.get("client_id") == client_id
                and str(data.get("aud", "")).rstrip("/") == self.config.resource.rstrip("/")
            )
        except Exception:
            return False

    async def verify_token(self, token):
        if len(token) > 8192:
            return None
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or header.get("crit"):
                return None
            ext_issuer = getattr(self.config, "external_issuer", "")
            if (header.get("typ") == "at+jwt" and ext_issuer and self.external_keys
                    and header.get("kid") in self.external_keys):
                ext_key = self.external_keys[header["kid"]]
                claims = jwt.decode(
                    token, ext_key, algorithms=["RS256"],
                    audience=self.config.resource, issuer=ext_issuer,
                    options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
                )
                sub, jti = claims["sub"], claims["jti"]
                client = claims.get("azp", claims.get("client_id"))
                scope = claims.get("scope", "")
                if (not isinstance(sub, str) or not 1 <= len(sub) <= 256
                        or not isinstance(jti, str) or not 1 <= len(jti) <= 256
                        or not isinstance(client, str) or not 1 <= len(client) <= 128
                        or not isinstance(scope, str)
                        or type(claims["exp"]) is not int or type(claims["iat"]) is not int
                        or claims["exp"] - claims["iat"] > 3600):
                    return None
                scopes = sorted(set(scope.split()) & SCOPES)
                if not scopes:
                    return None
                if not await self._check_external_active(token, sub, client):
                    return None
                return AccessToken(token=token, client_id=client, subject=sub, scopes=scopes,
                                   expires_at=claims["exp"], resource=self.config.resource,
                                   claims={"jti": jti, "issuer": ext_issuer})
            key = self.keys.get(header.get("kid"))
            if key is None:
                return None
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=self.config.resource,
                issuer=self.config.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]})
            sub, jti = claims["sub"], claims["jti"]
            client = claims.get("azp", claims.get("client_id"))
            scope = claims.get("scope", "")
            client_ok = client in self.config.client_ids or (
                self.store is not None and self.store.oauth_client_exists(client))
            if (not isinstance(sub, str) or not 1 <= len(sub) <= 256
                    or not isinstance(jti, str) or not 1 <= len(jti) <= 256
                    or not isinstance(client, str) or not client_ok or not isinstance(scope, str)
                    or type(claims["exp"]) is not int or type(claims["iat"]) is not int
                    or claims["exp"] - claims["iat"] > 3600
                    or not self.store.token_active(sub, jti)):
                return None
            scopes = sorted(set(scope.split()) & SCOPES)
            if not scopes:
                return None
            return AccessToken(token=token, client_id=client, subject=sub, scopes=scopes,
                               expires_at=claims["exp"], resource=self.config.resource,
                               claims={"jti": jti})
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            return None


class DeviceIdentityVerifier:
    """Enrollment needs both its one-time code and a signed existing KotSafe Firebase identity."""
    def __init__(self, config):
        self.project = config.firebase_project
        self.keys = _parse_rs256_jwks(config.firebase_jwks, 2048, "Firebase")

    def verify(self, token):
        if not isinstance(token, str) or len(token) > 8192: return None
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or header.get("crit"): return None
            key = self.keys.get(header.get("kid"))
            if key is None: return None
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=self.project,
                issuer="https://securetoken.google.com/" + self.project,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "auth_time"]})
            sub = claims["sub"]
            provider = claims.get("firebase", {}).get("sign_in_provider")
            import time
            if (not isinstance(sub, str) or not 1 <= len(sub) <= 128
                    or type(claims["auth_time"]) is not int or claims["auth_time"] > time.time()
                    or type(claims["exp"]) is not int or type(claims["iat"]) is not int
                    or claims["exp"] - claims["iat"] > 3600
                    or not provider or provider == "anonymous"
                    or (provider == "password" and claims.get("email_verified") is not True)):
                return None
            return sub
        except (jwt.PyJWTError, ValueError, KeyError, TypeError, AttributeError):
            return None
