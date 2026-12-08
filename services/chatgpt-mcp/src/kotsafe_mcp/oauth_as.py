"""Self-hosted OAuth 2.1 helpers (RS256 signing, PKCE S256, and Firebase consent HTML)."""
import base64
import hashlib
import hmac
import html
import json
import secrets
import uuid
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key
import jwt

CHATGPT_REDIRECT_HOSTS = frozenset(("chatgpt.com", "chat.openai.com"))


def load_signing_key(pem_bytes: bytes) -> tuple:
    key = load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ValueError("OAuth signing key must be an RSA private key >= 2048 bits")
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    thumbprint = hashlib.sha256(
        f"{jwk['n']}.{jwk['e']}".encode("ascii")
    ).hexdigest()[:16]
    jwk.update(kid="kotsafe-" + thumbprint, alg="RS256", use="sig")
    return key, jwk


def pkce_s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")


def verify_pkce_s256(verifier: str, expected_challenge: str) -> bool:
    if not isinstance(verifier, str) or not 43 <= len(verifier) <= 128:
        return False
    return hmac.compare_digest(pkce_s256(verifier), expected_challenge)


def allowed_chatgpt_redirect(uri: str, extra: frozenset[str] = frozenset()) -> bool:
    if not isinstance(uri, str) or not uri or len(uri) > 512:
        return False
    if uri in extra:
        return True
    try:
        parsed = urlsplit(uri)
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and parsed.hostname in CHATGPT_REDIRECT_HOSTS
        and not parsed.username
        and not parsed.password
        and parsed.port in (None, 443)
        and not parsed.fragment
        and parsed.path.startswith("/")
    )


def mint_access_token(
    private_key,
    kid: str,
    issuer: str,
    resource: str,
    subject: str,
    client_id: str,
    scopes: list[str],
    now: int,
) -> tuple[str, str, int]:
    jti = uuid.uuid4().hex
    exp = now + 3600
    claims = {
        "iss": issuer,
        "aud": resource,
        "sub": subject,
        "azp": client_id,
        "client_id": client_id,
        "scope": " ".join(sorted(set(scopes))),
        "iat": now,
        "exp": exp,
        "jti": jti,
    }
    token = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": kid})
    return token, jti, exp


def authorization_server_metadata(origin: str, scopes: frozenset[str]) -> dict:
    return {
        "issuer": origin,
        "authorization_endpoint": origin + "/oauth/authorize",
        "token_endpoint": origin + "/oauth/token",
        "registration_endpoint": origin + "/oauth/register",
        "revocation_endpoint": origin + "/oauth/revoke",
        "jwks_uri": origin + "/.well-known/jwks.json",
        "scopes_supported": sorted(scopes),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
    }


FIREBASE_APP_SRI = "sha384-ZaR6mWzmJtrRibZ1Vm7SoHFr8OXjyAuGAXalGDKqbxFT18oi/z+oZLIRFkpeNor1"
FIREBASE_AUTH_SRI = "sha384-I1LYojsZ5RM1cOda44Z2h42Qa6YfsQ1XkXxREnhp4ueYBR/4d1pG1K+NZM537Vsj"


def authorize_csp_header(csp_nonce: str, firebase_auth_domain: str, firebase_project: str) -> str:
    auth_host = (firebase_auth_domain or (firebase_project + ".firebaseapp.com")).strip()
    if not auth_host or any(ch in auth_host for ch in " \t\r\n;,'\""):
        auth_host = firebase_project + ".firebaseapp.com"
    return (
        "default-src 'none'; "
        f"script-src 'nonce-{csp_nonce}' https://www.gstatic.com https://apis.google.com; "
        "style-src 'unsafe-inline'; "
        "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com; "
        f"frame-src https://{auth_host} https://*.firebaseapp.com https://accounts.google.com; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'"
    )


def render_authorize_html(
    *,
    firebase_api_key: str,
    firebase_auth_domain: str,
    firebase_project: str,
    csrf_token: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str,
    scopes: list[str],
    csp_nonce: str = "",
) -> str:
    nonce_val = csp_nonce or secrets.token_urlsafe(16)
    payload = json.dumps({
        "firebaseConfig": {
            "apiKey": firebase_api_key,
            "authDomain": firebase_auth_domain or (firebase_project + ".firebaseapp.com"),
            "projectId": firebase_project,
        },
        "oauth": {
            "csrf": csrf_token,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "scopes": scopes,
        },
    }).replace("</", "<\\/")
    scope_items = "".join(f"<li><code>{html.escape(s)}</code></li>" for s in scopes)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Authorize ChatGPT — KotSafe</title>
  <style>
    body{{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e5e7eb;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:20px}}
    .card{{max-width:430px;width:100%;background:#111b2e;border:1px solid #24324d;border-radius:16px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,.45)}}
    h1{{margin:0 0 8px;font-size:20px;color:#fff}}
    p{{margin:0 0 16px;font-size:14px;line-height:1.5;color:#9ca3af}}
    ul{{margin:0 0 18px;padding-left:18px;font-size:13px;color:#cbd5e1;max-height:140px;overflow:auto}}
    button{{width:100%;padding:12px 14px;border-radius:10px;border:0;font-size:15px;font-weight:600;cursor:pointer;margin-bottom:10px}}
    .primary{{background:#2563eb;color:#fff}}
    .google{{background:#fff;color:#111827}}
    input{{width:100%;box-sizing:border-box;padding:11px 12px;margin-bottom:10px;border-radius:10px;border:1px solid #334155;background:#0b1220;color:#fff;font-size:14px}}
    .sep{{text-align:center;font-size:12px;color:#64748b;margin:10px 0}}
    .err{{color:#f87171;font-size:13px;min-height:18px;margin-top:6px}}
    .signed{{background:#0f2744;border:1px solid #1d4ed8;border-radius:10px;padding:12px;margin-bottom:14px;font-size:13px}}
    .hidden{{display:none}}
  </style>
</head>
<body>
  <div class="card">
    <h1>Connect KotSafe to ChatGPT</h1>
    <p>Sign in with your KotSafe account and approve access to your paired devices for ChatGPT.</p>
    <ul>{scope_items}</ul>
    <div id="signed-box" class="signed hidden">
      Signed in as <strong id="user-email"></strong>
    </div>
    <div id="auth-box">
      <button id="google-btn" class="google" type="button">Continue with Google</button>
      <div class="sep">or sign in with email</div>
      <form id="email-form">
        <input id="email" type="email" placeholder="KotSafe email" autocomplete="email" required>
        <input id="password" type="password" placeholder="Password" autocomplete="current-password" required>
        <button class="primary" type="submit">Sign in &amp; Authorize</button>
      </form>
    </div>
    <button id="allow-btn" class="primary hidden" type="button">Authorize ChatGPT</button>
    <div id="err" class="err"></div>
  </div>
  <script src="https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js" integrity="{FIREBASE_APP_SRI}" crossorigin="anonymous"></script>
  <script src="https://www.gstatic.com/firebasejs/10.14.1/firebase-auth-compat.js" integrity="{FIREBASE_AUTH_SRI}" crossorigin="anonymous"></script>
  <script nonce="{html.escape(nonce_val, quote=True)}">
    const BOOT = {payload};
    const errEl = document.getElementById('err');
    const authBox = document.getElementById('auth-box');
    const signedBox = document.getElementById('signed-box');
    const allowBtn = document.getElementById('allow-btn');
    function showErr(msg) {{ errEl.textContent = msg || 'Authentication failed'; }}
    async function finishWithUser(user) {{
      try {{
        errEl.textContent = '';
        const idToken = await user.getIdToken(true);
        const resp = await fetch('/oauth/authorize', {{
          method: 'POST',
          headers: {{'Content-Type': 'application/json'}},
          credentials: 'same-origin',
          body: JSON.stringify(Object.assign({{}}, BOOT.oauth, {{firebase_id_token: idToken}}))
        }});
        const data = await resp.json();
        if (!resp.ok || !data.redirect_to) {{
          showErr((data && data.error_description) || (data && data.error) || 'Authorization denied');
          return;
        }}
        window.location.assign(data.redirect_to);
      }} catch (e) {{
        showErr(e && e.message ? e.message : 'Network error');
      }}
    }}
    try {{
      firebase.initializeApp(BOOT.firebaseConfig);
      const auth = firebase.auth();
      auth.onAuthStateChanged(function(user) {{
        if (user) {{
          document.getElementById('user-email').textContent = user.email || user.uid;
          signedBox.classList.remove('hidden');
          allowBtn.classList.remove('hidden');
          allowBtn.onclick = function() {{ finishWithUser(user); }};
        }}
      }});
      document.getElementById('google-btn').onclick = async function() {{
        try {{
          errEl.textContent = '';
          const provider = new firebase.auth.GoogleAuthProvider();
          const res = await auth.signInWithPopup(provider);
          if (res && res.user) await finishWithUser(res.user);
        }} catch (e) {{
          if (e && e.code === 'auth/popup-blocked') {{
            await auth.signInWithRedirect(new firebase.auth.GoogleAuthProvider());
            return;
          }}
          showErr(e && e.message ? e.message : 'Google sign-in failed');
        }}
      }};
      document.getElementById('email-form').onsubmit = async function(ev) {{
        ev.preventDefault();
        try {{
          errEl.textContent = '';
          const res = await auth.signInWithEmailAndPassword(
            document.getElementById('email').value.trim(),
            document.getElementById('password').value
          );
          if (res && res.user) await finishWithUser(res.user);
        }} catch (e) {{
          showErr(e && e.message ? e.message : 'Email sign-in failed');
        }}
      }};
      auth.getRedirectResult().then(function(res) {{
        if (res && res.user) finishWithUser(res.user);
      }}).catch(function() {{}});
    }} catch (e) {{
      showErr('Sign-in widget failed to initialize');
    }}
  </script>
</body>
</html>"""
