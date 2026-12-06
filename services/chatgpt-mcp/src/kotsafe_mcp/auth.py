import jwt
from jwt import PyJWK
from mcp.server.auth.provider import AccessToken

from .contracts import SCOPES


class Verifier:
    """Pinned issuer/audience/client/algorithm; token-provided key URLs are ignored."""
    def __init__(self, config, store):
        self.config, self.store = config, store
        self.keys = {}
        for key in config.jwks["keys"]:
            kid = key.get("kid")
            if not isinstance(kid, str) or not kid or kid in self.keys:
                raise ValueError("JWKS keys need unique IDs")
            if key.get("alg", "RS256") != "RS256" or key.get("use", "sig") != "sig":
                raise ValueError("Only RS256 signing verification keys are accepted")
            parsed = PyJWK.from_dict(key, algorithm="RS256").key
            if parsed.key_size < 2048:
                raise ValueError("RSA verification keys must be at least 2048 bits")
            self.keys[kid] = parsed

    async def verify_token(self, token):
        if len(token) > 8192:
            return None
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or header.get("crit"):
                return None
            key = self.keys.get(header.get("kid"))
            if key is None:
                return None
            claims = jwt.decode(token, key, algorithms=["RS256"], audience=self.config.resource,
                issuer=self.config.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]})
            sub, jti = claims["sub"], claims["jti"]
            client = claims.get("azp", claims.get("client_id"))
            scope = claims.get("scope", "")
            if (not isinstance(sub, str) or not 1 <= len(sub) <= 256
                    or not isinstance(jti, str) or not 1 <= len(jti) <= 256
                    or client not in self.config.client_ids or not isinstance(scope, str)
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
        self.keys = {}
        for entry in config.firebase_jwks["keys"]:
            kid = entry.get("kid")
            if not isinstance(kid, str) or not kid or kid in self.keys or entry.get("alg", "RS256") != "RS256":
                raise ValueError("Invalid Firebase verification key")
            key = PyJWK.from_dict(entry, algorithm="RS256").key
            if key.key_size < 2048: raise ValueError("Firebase verification key is too small")
            self.keys[kid] = key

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
