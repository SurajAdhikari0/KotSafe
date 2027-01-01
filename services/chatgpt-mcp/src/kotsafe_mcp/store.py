"""Single-process pilot store. Every query involving a user is explicitly owner scoped."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
import uuid

from .contracts import (ACTION_CAPABILITY, ACTIVE_STATES, CAPABILITIES, SCOPES,
                        TERMINAL_STATES, Denied, Limited, sanitize_diagnostic)
from .oauth_as import allowed_chatgpt_redirect, verify_pkce_s256

ACTIVE_STATUS_SQL = "('QUEUED','DELIVERED','AWAITING_APPROVAL','APPROVED','EXECUTING','VERIFYING','RUNNING')"
IN_FLIGHT_STATUS_SQL = "('DELIVERED','AWAITING_APPROVAL','APPROVED','EXECUTING','VERIFYING','RUNNING')"
PROGRESS_TRANSITIONS = {
    "DELIVERED": frozenset(("AWAITING_APPROVAL", "APPROVED", "EXECUTING", "VERIFYING")),
    "AWAITING_APPROVAL": frozenset(("APPROVED", "EXECUTING")),
    "APPROVED": frozenset(("EXECUTING", "VERIFYING")),
    "EXECUTING": frozenset(("VERIFYING",)),
    "RUNNING": frozenset(("AWAITING_APPROVAL", "APPROVED", "EXECUTING", "VERIFYING")),
}


def normalize_terminal_status(status: str, error_code: str | None = None) -> tuple[str, str | None]:
    if status == "SUCCEEDED":
        return "SUCCEEDED", None
    if status == "DENIED":
        return "REJECTED", error_code or "ACCESS_DENIED"
    if status == "UNSUPPORTED":
        return "FAILED", error_code or "ACTION_UNSUPPORTED"
    if status == "CANCELED":
        return "CANCELLED", error_code or "OPERATION_CANCELLED"
    if status == "REJECTED":
        return "REJECTED", error_code or "LOCAL_APPROVAL_REJECTED"
    if status == "EXPIRED":
        return "EXPIRED", error_code or "OPERATION_EXPIRED"
    if status == "CANCELLED":
        return "CANCELLED", error_code or "OPERATION_CANCELLED"
    if status == "FAILED":
        return "FAILED", error_code or "EXECUTION_FAILED"
    return "UNKNOWN", error_code or "EXECUTION_STATE_INDETERMINATE"


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Store:
    def __init__(self, filename: str, clock=time.time):
        self.clock = clock
        self.lock = threading.RLock()
        if filename != ":memory:":
            p = Path(filename)
            p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if p.is_symlink():
                raise ValueError("Database must not be a symlink")
            fd = os.open(filename, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            os.chmod(filename, 0o600)
        self.db = sqlite3.connect(filename, check_same_thread=False, isolation_level=None, timeout=3)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
          PRAGMA journal_mode=WAL;
          PRAGMA foreign_keys=ON;
          CREATE TABLE IF NOT EXISTS owners (subject TEXT PRIMARY KEY, enabled INTEGER NOT NULL, account_id TEXT NOT NULL DEFAULT '', is_admin INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS revoked (jti TEXT PRIMARY KEY, expires INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES owners(subject), name TEXT NOT NULL,
            bootstrap TEXT UNIQUE, bootstrap_expires INTEGER, token TEXT UNIQUE,
            token_expires INTEGER, active INTEGER NOT NULL DEFAULT 1,
            seen INTEGER NOT NULL DEFAULT 0, permissions TEXT NOT NULL DEFAULT '[]',
            supported TEXT NOT NULL DEFAULT '[]');
          CREATE TABLE IF NOT EXISTS grants (
            subject TEXT NOT NULL, device TEXT NOT NULL REFERENCES devices(id),
            permissions TEXT NOT NULL, PRIMARY KEY(subject,device));
          CREATE TABLE IF NOT EXISTS operations (
            id TEXT PRIMARY KEY, owner TEXT NOT NULL, device TEXT NOT NULL REFERENCES devices(id),
            action TEXT NOT NULL, arguments TEXT NOT NULL, scope TEXT NOT NULL,
            idem TEXT NOT NULL, token_jti TEXT NOT NULL, token_expires INTEGER NOT NULL,
            status TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
            result TEXT, error_code TEXT, diagnostic_message TEXT, UNIQUE(owner,device,idem));
          CREATE INDEX IF NOT EXISTS pending ON operations(device,status,created);
          CREATE TABLE IF NOT EXISTS operation_transitions (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
            request_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            action TEXT NOT NULL,
            previous_state TEXT,
            new_state TEXT NOT NULL,
            timestamp INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            error_code TEXT,
            diagnostic_message TEXT);
          CREATE INDEX IF NOT EXISTS idx_operation_transitions_op ON operation_transitions(operation_id, seq);
          CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY, at INTEGER NOT NULL, owner TEXT NOT NULL,
            action TEXT NOT NULL, target TEXT NOT NULL, outcome TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS budgets (
            name TEXT PRIMARY KEY, window INTEGER NOT NULL, count INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS probe_token_issuance (
            operation TEXT PRIMARY KEY REFERENCES operations(id) ON DELETE CASCADE,
            issued INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS daily_probe_budgets (
            scope TEXT PRIMARY KEY, day INTEGER NOT NULL, count INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS connect_sessions (
            session_digest TEXT PRIMARY KEY,
            oauth_state_digest TEXT UNIQUE,
            browser_bind_digest TEXT,
            firebase_uid TEXT NOT NULL,
            device_name TEXT NOT NULL,
            permissions TEXT NOT NULL,
            client_id TEXT NOT NULL,
            code_verifier TEXT NOT NULL,
            nonce TEXT NOT NULL,
            handoff_digest TEXT UNIQUE,
            subject TEXT,
            expires INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS oauth_clients (
            client_id TEXT PRIMARY KEY,
            redirect_uris TEXT NOT NULL,
            created INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS oauth_codes (
            code_digest TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            subject TEXT NOT NULL,
            code_challenge TEXT NOT NULL,
            scopes TEXT NOT NULL,
            expires INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
            token_digest TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            subject TEXT NOT NULL,
            scopes TEXT NOT NULL,
            expires INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0);
        """)
        owner_cols = {row["name"] for row in self.db.execute("PRAGMA table_info(owners)")}
        if "account_id" not in owner_cols:
            self.db.execute("ALTER TABLE owners ADD COLUMN account_id TEXT NOT NULL DEFAULT ''")
            self.db.execute("UPDATE owners SET enabled=0")
        if "is_admin" not in owner_cols:
            self.db.execute("ALTER TABLE owners ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
        op_cols = {row["name"] for row in self.db.execute("PRAGMA table_info(operations)")}
        if "error_code" not in op_cols:
            self.db.execute("ALTER TABLE operations ADD COLUMN error_code TEXT")
        if "diagnostic_message" not in op_cols:
            self.db.execute("ALTER TABLE operations ADD COLUMN diagnostic_message TEXT")

    def close(self):
        self.db.close()

    def transaction(self, function):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                result = function()
                self.db.execute("COMMIT")
                return result
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def audit(self, owner, action, target, outcome):
        self.db.execute("INSERT INTO audit(at,owner,action,target,outcome) VALUES(?,?,?,?,?)",
                        (int(self.clock()), owner, action, target, outcome))

    def _record_transition_locked(self, op_id, request_id, device_id, action, previous_state, new_state,
                                  timestamp, expires_at, error_code=None, diagnostic_message=None,
                                  result_json=None, update_result=False):
        clean_diag = sanitize_diagnostic(diagnostic_message)
        if update_result:
            self.db.execute(
                "UPDATE operations SET status=?,result=?,error_code=?,diagnostic_message=? WHERE id=?",
                (new_state, result_json, error_code, clean_diag, op_id))
        else:
            self.db.execute(
                "UPDATE operations SET status=?,error_code=?,diagnostic_message=? WHERE id=?",
                (new_state, error_code, clean_diag, op_id))
        self.db.execute(
            """INSERT INTO operation_transitions(
                   operation_id, request_id, device_id, action, previous_state,
                   new_state, timestamp, expires_at, error_code, diagnostic_message)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (op_id, request_id, device_id, action, previous_state, new_state,
             timestamp, expires_at, error_code, clean_diag))

    def _cancel_active_locked(self, column, value, now, reason):
        rows = self.db.execute(
            f"SELECT id,owner,device,action,idem,status,expires FROM operations WHERE {column}=? AND status IN {ACTIVE_STATUS_SQL}",
            (value,)).fetchall()
        for row in rows:
            self._record_transition_locked(
                row["id"], row["idem"], row["device"], row["action"],
                row["status"], "CANCELLED", now, row["expires"],
                "OPERATION_CANCELLED", reason, None, True)
            self.audit(row["owner"], row["action"], row["id"], "CANCELLED")

    def sweep_expired_locked(self, now: int, device: str | None = None) -> int:
        where = f"expires<=? AND status IN {ACTIVE_STATUS_SQL}"
        params = (now, device) if device is not None else (now,)
        if device is not None:
            where += " AND device=?"
        rows = self.db.execute(
            f"SELECT id,owner,device,action,idem,status,expires,result FROM operations WHERE {where}",
            params).fetchall()
        for row in rows:
            if row["status"] in ("QUEUED", "AWAITING_APPROVAL"):
                new_state = "EXPIRED"
                error_code = "OPERATION_EXPIRED"
                diag = "Command expired before device completed execution"
            else:
                new_state = "UNKNOWN"
                error_code = "OPERATION_TIMED_OUT"
                diag = "Device did not acknowledge completion before command expiration"
            self._record_transition_locked(
                row["id"], row["idem"], row["device"], row["action"],
                row["status"], new_state, now, row["expires"],
                error_code, diag, row["result"], False)
            self.audit(row["owner"], row["action"], row["id"], new_state)
        return len(rows)

    def sweep_expired(self) -> int:
        return self.transaction(lambda: self.sweep_expired_locked(int(self.clock())))

    def _bind_owner_locked(self, subject, enabled, account_id):
        if account_id is None:
            self.db.execute("UPDATE owners SET enabled=? WHERE subject=?", (int(enabled), subject))
            return
        if not isinstance(account_id, str) or not 1 <= len(account_id) <= 128:
            raise ValueError("A verified Firebase UID is required")
        old = self.db.execute("SELECT account_id FROM owners WHERE subject=?", (subject,)).fetchone()
        if old and old[0] != account_id:
            self.db.execute("UPDATE devices SET active=0,token=NULL,bootstrap=NULL,permissions='[]' WHERE owner=?", (subject,))
            self._cancel_active_locked("owner", subject, int(self.clock()), "Owner account changed")
        self.db.execute(
            "INSERT INTO owners(subject,enabled,account_id) VALUES(?,?,?) ON CONFLICT(subject) DO UPDATE SET enabled=excluded.enabled,account_id=excluded.account_id",
            (subject, int(enabled), account_id))

    def set_owner(self, subject, enabled, account_id=None):
        self.transaction(lambda: self._bind_owner_locked(subject, enabled, account_id))

    def set_admin(self, subject: str, admin: bool):
        def run():
            row = self.db.execute("SELECT enabled FROM owners WHERE subject=?", (subject,)).fetchone()
            if not row:
                raise Denied("Owner not found")
            self.db.execute("UPDATE owners SET is_admin=? WHERE subject=?", (int(bool(admin)), subject))
            self.audit(subject, "owner_admin", subject, "GRANTED" if admin else "REVOKED")
        self.transaction(run)

    def is_admin(self, subject: str, config_admins: frozenset[str] = frozenset()) -> bool:
        with self.lock:
            row = self.db.execute("SELECT enabled, is_admin FROM owners WHERE subject=?", (subject,)).fetchone()
            if not row or not row["enabled"]:
                return False
            return bool(row["is_admin"]) or subject in config_admins

    def token_active(self, subject, jti):
        with self.lock:
            owner = self.db.execute("SELECT enabled FROM owners WHERE subject=?", (subject,)).fetchone()
            revoked = self.db.execute("SELECT 1 FROM revoked WHERE jti=? AND expires>?", (jti, int(self.clock()))).fetchone()
            return bool(owner and owner[0] and not revoked)

    def revoke_token(self, jti, expires):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO revoked VALUES(?,?)", (jti, expires))

    def budget(self, name, maximum, seconds=60):
        def run():
            window = int(self.clock()) // seconds
            row = self.db.execute("SELECT window,count FROM budgets WHERE name=?", (name,)).fetchone()
            count = row[1] + 1 if row and row[0] == window else 1
            if count > maximum:
                raise Limited("Request budget exceeded; retry later")
            self.db.execute("INSERT OR REPLACE INTO budgets VALUES(?,?,?)", (name, window, count))
        self.transaction(run)

    def pair(self, owner, name, permissions):
        if not set(permissions) <= CAPABILITIES:
            raise ValueError("Unknown capability")
        def run():
            if not self.token_active(owner, ""):
                raise Denied("Owner is not enabled")
            device, code = uuid.uuid4().hex, secrets.token_urlsafe(32)
            self.db.execute("INSERT INTO devices(id,owner,name,bootstrap,bootstrap_expires) VALUES(?,?,?,?,?)",
                            (device, owner, name[:80], digest(code), int(self.clock()) + 300))
            self.db.execute("INSERT INTO grants VALUES(?,?,?)", (owner, device, json.dumps(sorted(set(permissions)))))
            self.audit(owner, "device_pairing_created", device, "CREATED")
            return {"device_id": device, "pairing_code": code, "expires_in": 300}
        return self.transaction(run)

    def enroll(self, code, account_id):
        def run():
            row = self.db.execute("SELECT * FROM devices WHERE bootstrap=? AND active=1", (digest(code),)).fetchone()
            now = int(self.clock())
            if not row or row["bootstrap_expires"] <= now or not self.token_active(row["owner"], ""):
                raise Denied("Invalid or expired enrollment")
            owner = self.db.execute("SELECT account_id FROM owners WHERE subject=?", (row["owner"],)).fetchone()
            if not account_id or not owner or owner[0] != account_id:
                raise Denied("Enrollment account does not match")
            token = secrets.token_urlsafe(32)
            self.db.execute("UPDATE devices SET bootstrap=NULL,token=?,token_expires=? WHERE id=?",
                            (digest(token), now + 30 * 86400, row["id"]))
            self.audit(row["owner"], "device_enrolled", row["id"], "SUCCEEDED")
            return {"device_id": row["id"], "device_token": token, "expires_at": now + 30 * 86400}
        return self.transaction(run)

    def start_connect(self, firebase_uid: str, device_name: str, permissions, client_id: str) -> dict:
        if not set(permissions) <= CAPABILITIES or not isinstance(firebase_uid, str) or not 1 <= len(firebase_uid) <= 128:
            raise ValueError("Invalid connect request")
        cleaned_name = " ".join(device_name.split())[:80]
        if not cleaned_name:
            raise ValueError("Device name is required")
        perms = json.dumps(sorted(set(permissions)))
        def run():
            now = int(self.clock())
            self.db.execute("DELETE FROM connect_sessions WHERE expires<=? OR used=1", (now,))
            session = secrets.token_urlsafe(32)
            verifier = secrets.token_urlsafe(48)
            nonce = secrets.token_urlsafe(24)
            self.db.execute(
                """INSERT INTO connect_sessions(
                       session_digest, firebase_uid, device_name, permissions,
                       client_id, code_verifier, nonce, expires, used)
                   VALUES(?,?,?,?,?,?,?,?,0)""",
                (digest(session), firebase_uid, cleaned_name, perms, client_id, verifier, nonce, now + 300))
            self.audit(firebase_uid, "connect_started", cleaned_name, "CREATED")
            return {"session": session, "expires_in": 300}
        return self.transaction(run)

    def begin_connect_authorize(self, session_token: str) -> dict:
        if not isinstance(session_token, str) or len(session_token) != 43:
            raise Denied("Invalid connect session")
        def run():
            now = int(self.clock())
            row = self.db.execute(
                """SELECT session_digest, client_id, code_verifier, nonce, expires, used, handoff_digest
                   FROM connect_sessions WHERE session_digest=?""",
                (digest(session_token),)).fetchone()
            if not row or row["used"] or row["handoff_digest"] or row["expires"] <= now:
                raise Denied("Invalid or expired connect session")
            oauth_state = secrets.token_urlsafe(32)
            browser_bind = secrets.token_urlsafe(32)
            challenge = base64.urlsafe_b64encode(
                hashlib.sha256(row["code_verifier"].encode("ascii")).digest()
            ).rstrip(b"=").decode("ascii")
            self.db.execute(
                "UPDATE connect_sessions SET oauth_state_digest=?, browser_bind_digest=? WHERE session_digest=?",
                (digest(oauth_state), digest(browser_bind), row["session_digest"]))
            return {
                "client_id": row["client_id"],
                "oauth_state": oauth_state,
                "browser_bind": browser_bind,
                "code_challenge": challenge,
                "nonce": row["nonce"],
            }
        return self.transaction(run)

    def claim_connect_callback(self, oauth_state: str, browser_bind: str) -> dict:
        if not isinstance(oauth_state, str) or len(oauth_state) != 43 or not isinstance(browser_bind, str) or len(browser_bind) != 43:
            raise Denied("Invalid callback state")
        def run():
            now = int(self.clock())
            row = self.db.execute(
                """SELECT session_digest, browser_bind_digest, client_id, code_verifier, nonce, expires, used, handoff_digest
                   FROM connect_sessions WHERE oauth_state_digest=?""",
                (digest(oauth_state),)).fetchone()
            if (not row or row["used"] or row["handoff_digest"] or row["expires"] <= now
                    or row["browser_bind_digest"] != digest(browser_bind)):
                raise Denied("Invalid or expired connect callback")
            # Single-use callback claim stops duplicate authorization code replays.
            self.db.execute(
                "UPDATE connect_sessions SET oauth_state_digest=NULL, browser_bind_digest=NULL WHERE session_digest=?",
                (row["session_digest"],))
            return {
                "session_digest": row["session_digest"],
                "client_id": row["client_id"],
                "code_verifier": row["code_verifier"],
                "nonce": row["nonce"],
            }
        return self.transaction(run)

    def issue_connect_handoff(self, session_digest: str, subject: str) -> str:
        if not isinstance(subject, str) or not 1 <= len(subject) <= 256:
            raise Denied("Invalid authenticated subject")
        def run():
            now = int(self.clock())
            row = self.db.execute(
                "SELECT used, handoff_digest, expires FROM connect_sessions WHERE session_digest=?",
                (session_digest,)).fetchone()
            if not row or row["used"] or row["handoff_digest"] or row["expires"] <= now:
                raise Denied("Invalid or expired connect session")
            handoff = secrets.token_urlsafe(32)
            self.db.execute(
                "UPDATE connect_sessions SET handoff_digest=?, subject=?, expires=? WHERE session_digest=?",
                (digest(handoff), subject, now + 300, session_digest))
            self.audit(subject, "connect_handoff_issued", session_digest[:12], "ISSUED")
            return handoff
        return self.transaction(run)

    def _create_enrolled_device_locked(self, subject, firebase_uid, device_name, capabilities, audit_action, now):
        self._bind_owner_locked(subject, True, firebase_uid)
        perms = sorted(set(capabilities) & CAPABILITIES)
        cleaned_name = " ".join(device_name.split())[:80] or "KotSafe Android"
        device = uuid.uuid4().hex
        token = secrets.token_urlsafe(32)
        expires_at = now + 30 * 86400
        self.db.execute(
            "INSERT INTO devices(id,owner,name,bootstrap,bootstrap_expires,token,token_expires,active) VALUES(?,?,?,NULL,NULL,?,?,1)",
            (device, subject, cleaned_name, digest(token), expires_at))
        self.db.execute("INSERT INTO grants VALUES(?,?,?)", (subject, device, json.dumps(perms)))
        self.audit(subject, audit_action, device, "SUCCEEDED")
        return {"device_id": device, "device_token": token, "expires_at": expires_at, "granted_capabilities": perms}

    def self_enroll_device(self, firebase_uid: str, device_name: str, capabilities: list[str]) -> dict:
        if not set(capabilities) <= CAPABILITIES or not isinstance(firebase_uid, str) or not 1 <= len(firebase_uid) <= 128:
            raise ValueError("Invalid device enrollment")
        return self.transaction(lambda: self._create_enrolled_device_locked(
            firebase_uid, firebase_uid, device_name, capabilities, "device_self_enrolled", int(self.clock())))

    def register_oauth_client(self, redirect_uris: list[str]) -> dict:
        if not redirect_uris or len(redirect_uris) > 4 or any(not allowed_chatgpt_redirect(uri) for uri in redirect_uris):
            raise ValueError("Unsupported redirect URI")
        cleaned = list(dict.fromkeys(redirect_uris))
        def run():
            now = int(self.clock())
            total = self.db.execute("SELECT count(*) FROM oauth_clients").fetchone()[0]
            if total >= 5000:
                # Evict only idle clients with no active refresh tokens or unexpired auth codes.
                self.db.execute(
                    """DELETE FROM oauth_clients WHERE client_id IN (
                           SELECT c.client_id FROM oauth_clients c
                           WHERE c.created < ?
                             AND NOT EXISTS (
                                 SELECT 1 FROM oauth_refresh_tokens rt
                                 WHERE rt.client_id = c.client_id AND rt.revoked = 0 AND rt.expires > ?
                             )
                             AND NOT EXISTS (
                                 SELECT 1 FROM oauth_codes oc
                                 WHERE oc.client_id = c.client_id AND oc.used = 0 AND oc.expires > ?
                             )
                           ORDER BY c.created ASC LIMIT 500
                       )""",
                    (now - 300, now, now))
                total = self.db.execute("SELECT count(*) FROM oauth_clients").fetchone()[0]
                if total >= 10000:
                    raise Limited("Client registration capacity reached; retry later")
            client_id = "kotsafe_dcr_" + secrets.token_urlsafe(18)
            self.db.execute("INSERT INTO oauth_clients VALUES(?,?,?)", (client_id, json.dumps(cleaned), now))
            return {
                "client_id": client_id,
                "redirect_uris": cleaned,
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            }
        return self.transaction(run)

    def oauth_client_exists(self, client_id: str) -> bool:
        if not isinstance(client_id, str) or not client_id:
            return False
        with self.lock:
            return bool(self.db.execute("SELECT 1 FROM oauth_clients WHERE client_id=?", (client_id,)).fetchone())

    def oauth_client_allowed(self, client_id: str, redirect_uri: str, static_clients: frozenset[str]) -> bool:
        if not isinstance(client_id, str) or not allowed_chatgpt_redirect(redirect_uri):
            return False
        if client_id in static_clients:
            return True
        with self.lock:
            row = self.db.execute("SELECT redirect_uris FROM oauth_clients WHERE client_id=?", (client_id,)).fetchone()
            return bool(row and redirect_uri in json.loads(row["redirect_uris"]))

    def create_oauth_code(self, client_id: str, redirect_uri: str, subject: str, code_challenge: str, scopes: list[str]) -> str:
        if (not isinstance(subject, str) or not 1 <= len(subject) <= 128
                or not allowed_chatgpt_redirect(redirect_uri) or not set(scopes) <= SCOPES or not scopes):
            raise Denied("Invalid OAuth authorization request")
        def run():
            now = int(self.clock())
            self._bind_owner_locked(subject, True, subject)
            code = secrets.token_urlsafe(32)
            self.db.execute(
                "INSERT INTO oauth_codes VALUES(?,?,?,?,?,?,?,0)",
                (digest(code), client_id, redirect_uri, subject, code_challenge,
                 json.dumps(sorted(set(scopes))), now + 120))
            self.audit(subject, "oauth_code_issued", client_id[:32], "ISSUED")
            return code
        return self.transaction(run)

    def exchange_oauth_code(self, code: str, client_id: str, redirect_uri: str, code_verifier: str) -> dict:
        if not isinstance(code, str) or len(code) != 43:
            raise Denied("Invalid authorization code")
        def run():
            now = int(self.clock())
            row = self.db.execute("SELECT * FROM oauth_codes WHERE code_digest=?", (digest(code),)).fetchone()
            if (not row or row["used"] or row["expires"] <= now or row["client_id"] != client_id
                    or row["redirect_uri"] != redirect_uri
                    or not verify_pkce_s256(code_verifier, row["code_challenge"])
                    or not self.token_active(row["subject"], "")):
                raise Denied("Invalid or expired authorization code")
            self.db.execute("UPDATE oauth_codes SET used=1 WHERE code_digest=?", (row["code_digest"],))
            scopes = json.loads(row["scopes"])
            refresh = secrets.token_urlsafe(32)
            self.db.execute(
                "INSERT INTO oauth_refresh_tokens VALUES(?,?,?,?,?,0)",
                (digest(refresh), client_id, row["subject"], json.dumps(scopes), now + 30 * 86400))
            self.audit(row["subject"], "oauth_token_issued", client_id[:32], "SUCCEEDED")
            return {"subject": row["subject"], "scopes": scopes, "refresh_token": refresh}
        return self.transaction(run)

    def rotate_refresh_token(self, refresh_token: str, client_id: str) -> dict:
        if not isinstance(refresh_token, str) or len(refresh_token) != 43:
            raise Denied("Invalid refresh token")
        def run():
            now = int(self.clock())
            row = self.db.execute("SELECT * FROM oauth_refresh_tokens WHERE token_digest=?", (digest(refresh_token),)).fetchone()
            if (not row or row["revoked"] or row["expires"] <= now or row["client_id"] != client_id
                    or not self.token_active(row["subject"], "")):
                raise Denied("Invalid or expired refresh token")
            self.db.execute("UPDATE oauth_refresh_tokens SET revoked=1 WHERE token_digest=?", (row["token_digest"],))
            scopes = json.loads(row["scopes"])
            next_refresh = secrets.token_urlsafe(32)
            self.db.execute(
                "INSERT INTO oauth_refresh_tokens VALUES(?,?,?,?,?,0)",
                (digest(next_refresh), client_id, row["subject"], json.dumps(scopes), now + 30 * 86400))
            return {"subject": row["subject"], "scopes": scopes, "refresh_token": next_refresh}
        return self.transaction(run)

    def revoke_oauth_token(self, token: str):
        if not isinstance(token, str) or not token:
            return
        with self.lock:
            self.db.execute("UPDATE oauth_refresh_tokens SET revoked=1 WHERE token_digest=?", (digest(token),))

    def complete_connect_handoff(self, handoff_code: str, firebase_uid: str) -> dict:
        if not isinstance(handoff_code, str) or len(handoff_code) != 43:
            raise Denied("Invalid pairing handoff")
        def run():
            now = int(self.clock())
            row = self.db.execute(
                """SELECT session_digest, firebase_uid, device_name, permissions, subject, expires, used
                   FROM connect_sessions WHERE handoff_digest=?""",
                (digest(handoff_code),)).fetchone()
            if (not row or row["used"] or row["expires"] <= now
                    or not firebase_uid or row["firebase_uid"] != firebase_uid or not row["subject"]):
                raise Denied("Invalid or expired pairing handoff")
            self.db.execute(
                "UPDATE connect_sessions SET used=1, handoff_digest=NULL WHERE session_digest=?",
                (row["session_digest"],))
            return self._create_enrolled_device_locked(
                row["subject"], firebase_uid, row["device_name"],
                json.loads(row["permissions"]), "device_self_paired", now)
        return self.transaction(run)

    def device_token(self, token):
        if len(token) != 43:
            raise Denied("Invalid device credential")
        with self.lock:
            row = self.db.execute("SELECT * FROM devices WHERE token=? AND active=1 AND token_expires>?",
                                  (digest(token), int(self.clock()))).fetchone()
            if not row or not self.token_active(row["owner"], ""):
                raise Denied("Invalid device credential")
            return dict(row)

    def disconnect(self, device):
        def run():
            now = int(self.clock())
            self.db.execute("UPDATE devices SET active=0,token=NULL,bootstrap=NULL,permissions='[]' WHERE id=?", (device,))
            self._cancel_active_locked("device", device, now, "Device disconnected")
        self.transaction(run)

    def set_grant(self, owner, device, permissions):
        if not set(permissions) <= CAPABILITIES:
            raise ValueError("Unknown capability")
        with self.lock:
            row = self.db.execute("SELECT 1 FROM devices WHERE id=? AND owner=?", (device, owner)).fetchone()
            if not row:
                raise Denied("Device unavailable")
            self.db.execute("UPDATE grants SET permissions=? WHERE subject=? AND device=?",
                            (json.dumps(sorted(set(permissions))), owner, device))

    def require(self, owner, device, capability, freshness):
        row = self.db.execute("""SELECT d.*,g.permissions AS grant_permissions FROM devices d
              JOIN grants g ON g.device=d.id AND g.subject=?
              WHERE d.id=? AND d.owner=? AND d.active=1""", (owner, device, owner)).fetchone()
        if not row or not self.token_active(owner, ""):
            raise Denied("Device unavailable or access denied")
        allowed = set(json.loads(row["permissions"])) & set(json.loads(row["grant_permissions"]))
        if capability not in allowed or int(self.clock()) - row["seen"] > freshness:
            raise Denied("Device offline, permission disabled, or access denied")
        return row

    def list_devices(self, owner, scopes, freshness):
        with self.lock:
            rows = self.db.execute("SELECT id FROM devices WHERE owner=? AND active=1 ORDER BY id LIMIT 100", (owner,)).fetchall()
            result = []
            for row in rows:
                try:
                    d = self.require(owner, row[0], "status", freshness)
                    if "kotsafe:status" in scopes:
                        result.append({"device_id": d["id"], "name": d["name"], "last_seen": d["seen"],
                                       "supported_actions": json.loads(d["supported"])})
                except Denied:
                    continue
            return result

    @staticmethod
    def operation_capability(row):
        capability = ACTION_CAPABILITY.get(row["action"])
        if capability is None or row["scope"] != "kotsafe:" + capability:
            raise Denied("Operation permission changed; submit a new request")
        return capability

    def submit(self, principal, device, action, arguments, idem, freshness, ttl,
               admin_subjects: frozenset[str] = frozenset()):
        capability = ACTION_CAPABILITY[action]
        scope = "kotsafe:" + capability
        if scope not in principal.scopes:
            raise Denied("Required OAuth scope is missing")
        if action == "set_exit_node_state" and (
            "share_gps" in arguments or "local_network_full" in arguments
        ) and not self.is_admin(principal.subject, admin_subjects):
            raise Denied("MCP admin access is required to change host GPS sharing or full local network access")
        def run():
            now = int(self.clock())
            self.sweep_expired_locked(now, device)
            if not self.token_active(principal.subject, principal.claims["jti"]):
                raise Denied("Authorization revoked")
            row = self.require(principal.subject, device, capability, freshness)
            if action not in json.loads(row["supported"]):
                raise Denied("Operation unsupported by this device")
            args = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
            existing = self.db.execute("SELECT * FROM operations WHERE owner=? AND device=? AND idem=?",
                                       (principal.subject, device, idem)).fetchone()
            if existing:
                self.operation_capability(existing)
                previous_args = json.loads(existing["arguments"])
                if existing["action"] == "run_local_analysis":
                    previous_args.pop("evidence_capabilities", None)
                if existing["action"] != action or previous_args != arguments:
                    raise Denied("Idempotency key conflicts with an existing operation")
                return {"operation_id": existing["id"], "request_id": existing["idem"],
                        "status": existing["status"], "expires_at": existing["expires"]}
            if action == "probe_exit_nodes":
                # After ownership checks and retry deduplication, within this atomic admission transaction.
                name = "probe:" + device
                window = now // 60
                budget = self.db.execute("SELECT window,count FROM budgets WHERE name=?", (name,)).fetchone()
                if budget and budget[0] == window and budget[1] >= 1:
                    raise Limited("Exit probes are limited to one per device per minute")
                self.db.execute("INSERT OR REPLACE INTO budgets VALUES(?,?,1)", (name, window))
            count = self.db.execute(
                f"SELECT count(*) FROM operations WHERE device=? AND status IN {ACTIVE_STATUS_SQL} AND expires>?",
                (device, now)).fetchone()[0]
            if count >= 4:
                raise Limited("Device command queue is full")
            op = uuid.uuid4().hex
            expires_at = min(now + ttl, principal.expires_at)
            # Analysis can use evidence only if the OAuth scope, operator grant and local toggle all allow it.
            if action == "run_local_analysis":
                evidence = set(json.loads(row["permissions"])) & set(json.loads(row["grant_permissions"]))
                evidence &= {scope.removeprefix("kotsafe:") for scope in principal.scopes}
                delivery_args = {**arguments, "evidence_capabilities": sorted(evidence & {"status", "reports"})}
                args = json.dumps(delivery_args, sort_keys=True, separators=(",", ":"))
            self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,?)",
                (op, principal.subject, device, action, args, scope, idem, principal.claims["jti"],
                 principal.expires_at, "QUEUED", now, expires_at, "Queued for device delivery"))
            self.db.execute(
                """INSERT INTO operation_transitions(
                       operation_id, request_id, device_id, action, previous_state,
                       new_state, timestamp, expires_at, error_code, diagnostic_message)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (op, idem, device, action, None, "QUEUED", now, expires_at, None, "Queued for device delivery"))
            self.audit(principal.subject, action, op, "QUEUED")
            return {"operation_id": op, "request_id": idem, "status": "QUEUED", "expires_at": expires_at}
        return self.transaction(run)

    def poll(self, device, permissions, supported):
        if not set(permissions) <= CAPABILITIES:
            raise Denied("Unknown permission")
        def run():
            now = int(self.clock())
            self.db.execute("UPDATE devices SET seen=?,permissions=?,supported=? WHERE id=? AND active=1",
                            (now, json.dumps(sorted(set(permissions))), json.dumps(sorted(set(supported))), device))
            self.sweep_expired_locked(now, device)
            if self.db.execute(
                f"SELECT 1 FROM operations WHERE device=? AND status IN {IN_FLIGHT_STATUS_SQL}",
                (device,)).fetchone():
                return {"command": None, "poll_after_seconds": 30}
            rows = self.db.execute("SELECT * FROM operations WHERE device=? AND status='QUEUED' ORDER BY created LIMIT 4", (device,)).fetchall()
            for row in rows:
                reject_code = None
                reject_diag = None
                try:
                    self.require(row["owner"], device, self.operation_capability(row), 75)
                    if not self.token_active(row["owner"], row["token_jti"]) or row["token_expires"] <= now:
                        reject_code = "AUTHORIZATION_REVOKED"
                        reject_diag = "OAuth authorization revoked or expired before dispatch"
                        raise Denied(reject_diag)
                    if row["action"] not in supported:
                        reject_code = "ACTION_UNSUPPORTED"
                        reject_diag = "Connected device does not support requested action"
                        raise Denied(reject_diag)
                except Denied:
                    self._record_transition_locked(
                        row["id"], row["idem"], row["device"], row["action"],
                        row["status"], "REJECTED", now, row["expires"],
                        reject_code or "PERMISSION_REVOKED",
                        reject_diag or "Required device permission was disabled before dispatch")
                    self.audit(row["owner"], row["action"], row["id"], "REJECTED")
                    continue
                self._record_transition_locked(
                    row["id"], row["idem"], row["device"], row["action"],
                    "QUEUED", "DELIVERED", now, row["expires"],
                    None, "Delivered command to KotSafe device agent")
                self.audit(row["owner"], row["action"], row["id"], "DELIVERED")
                return {"command": {"operation_id": row["id"], "request_id": row["idem"],
                                    "action": row["action"],
                                    "parameters": json.loads(row["arguments"]), "expires_at": row["expires"]},
                        "poll_after_seconds": 30}
            return {"command": None, "poll_after_seconds": 30}
        return self.transaction(run)

    def transition_progress(self, device, operation, new_state, error_code=None, diagnostic_message=None):
        def run():
            now = int(self.clock())
            row = self.db.execute("SELECT * FROM operations WHERE id=? AND device=?", (operation, device)).fetchone()
            if not row:
                raise Denied("Operation unavailable")
            if row["expires"] <= now and row["status"] in ACTIVE_STATES:
                self.sweep_expired_locked(now, device)
                raise Denied("Operation expired")
            self.operation_capability(row)
            if row["status"] == new_state:
                return {"accepted": True, "duplicate": True, "status": new_state}
            allowed_next = PROGRESS_TRANSITIONS.get(row["status"], frozenset())
            if new_state not in allowed_next or row["expires"] <= now:
                raise Denied("Invalid operation state transition")
            self.require(row["owner"], device, self.operation_capability(row), 120)
            if not self.token_active(row["owner"], row["token_jti"]):
                raise Denied("Authorization revoked")
            self._record_transition_locked(
                row["id"], row["idem"], row["device"], row["action"],
                row["status"], new_state, now, row["expires"],
                error_code, diagnostic_message)
            self.audit(row["owner"], row["action"], operation, new_state)
            return {"accepted": True, "duplicate": False, "status": new_state}
        return self.transaction(run)

    def finish(self, device, operation, status, data, error_code=None, diagnostic_message=None):
        encoded = json.dumps(data, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode()) > 16384:
            raise Limited("Result exceeds 16 KiB")
        norm_status, default_code = normalize_terminal_status(status, error_code)
        if error_code is None and isinstance(data.get("error_code"), str):
            raw_code = data["error_code"].strip().upper()
            if raw_code and all(c.isalnum() or c == "_" for c in raw_code) and len(raw_code) <= 64:
                error_code = raw_code
        if diagnostic_message is None and isinstance(data.get("reason"), str):
            diagnostic_message = data["reason"]
        final_code = None if norm_status == "SUCCEEDED" else (error_code or default_code)
        final_diag = sanitize_diagnostic(diagnostic_message) or (
            "Operation verified and completed" if norm_status == "SUCCEEDED" else None)

        def run():
            now = int(self.clock())
            row = self.db.execute("SELECT * FROM operations WHERE id=? AND device=?", (operation, device)).fetchone()
            if not row:
                raise Denied("Operation is not accepting a result")
            if row["expires"] <= now and row["status"] in ACTIVE_STATES:
                self.sweep_expired_locked(now, device)
                raise Denied("Operation is not accepting a result")
            if norm_status == "SUCCEEDED" and row["action"] in {
                "get_scan_status", "control_scan", "list_scan_jobs", "get_scan_findings",
                "get_scan_history", "get_antivirus_diagnostics"
            }:
                from .contracts import ScanJobResponse, ScanPageResponse, AntivirusDiagnosticsResponse
                from pydantic import ValidationError
                contract = (ScanJobResponse if row["action"] in {"get_scan_status", "control_scan"}
                            else AntivirusDiagnosticsResponse if row["action"] == "get_antivirus_diagnostics" else ScanPageResponse)
                try:
                    contract.model_validate(data)
                    if row["action"] in {"get_scan_status", "control_scan"} and data["job"]["scan_job_id"] != json.loads(row["arguments"])["scan_job_id"]:
                        raise Denied("Scan response does not match requested job")
                except ValidationError:
                    raise Denied("Invalid scan response contract") from None
            if row["status"] == norm_status and (row["result"] or "{}") == encoded:
                self.require(row["owner"], device, self.operation_capability(row), 120)
                if not self.token_active(row["owner"], row["token_jti"]):
                    raise Denied("Authorization revoked")
                return {"accepted": True, "duplicate": True, "status": norm_status}
            if row["status"] in TERMINAL_STATES or row["status"] == "CANCELED" or row["expires"] <= now:
                raise Denied("Operation is not accepting a result")
            self.require(row["owner"], device, self.operation_capability(row), 120)
            for capability in data.get("evidence_capabilities", []):
                if capability not in CAPABILITIES:
                    raise Denied("Invalid evidence scope")
                self.require(row["owner"], device, capability, 120)
            if not self.token_active(row["owner"], row["token_jti"]):
                raise Denied("Authorization revoked")
            self._record_transition_locked(
                row["id"], row["idem"], row["device"], row["action"],
                row["status"], norm_status, now, row["expires"],
                final_code, final_diag, encoded, True)
            self.audit(row["owner"], row["action"], operation, norm_status)
            return {"accepted": True, "duplicate": False, "status": norm_status}
        return self.transaction(run)

    def claim_probe_token(self, device, operation):
        def run():
            row = self.db.execute("SELECT * FROM operations WHERE id=? AND device=?", (operation, device)).fetchone()
            now = int(self.clock())
            if (not row or row["action"] != "probe_exit_nodes"
                    or row["status"] not in ("DELIVERED", "APPROVED", "EXECUTING", "VERIFYING", "RUNNING")
                    or row["expires"] <= now or row["token_expires"] <= now
                    or not self.token_active(row["owner"], row["token_jti"])):
                raise Denied("Probe authorization is not active")
            self.require(row["owner"], device, "exit_nodes", 75)
            if self.db.execute("SELECT 1 FROM probe_token_issuance WHERE operation=?", (operation,)).fetchone():
                raise Limited("Measurement token was already requested for this operation")
            day = now // 86400
            for scope, maximum in (("global", 1000), ("owner:" + digest(row["owner"]), 20)):
                budget = self.db.execute("SELECT day,count FROM daily_probe_budgets WHERE scope=?", (scope,)).fetchone()
                count = budget[1] + 1 if budget and budget[0] == day else 1
                if count > maximum: raise Limited("Daily measurement budget exceeded")
                self.db.execute("INSERT OR REPLACE INTO daily_probe_budgets VALUES(?,?,?)", (scope, day, count))
            self.db.execute("INSERT INTO probe_token_issuance VALUES(?,?)", (operation, now))
            self.audit(row["owner"], "measurement_token_requested", operation, "CLAIMED")
        self.transaction(run)

    def operation(self, principal, operation, freshness):
        def read_op():
            now = int(self.clock())
            row = self.db.execute("SELECT * FROM operations WHERE id=? AND owner=?", (operation, principal.subject)).fetchone()
            if not row or row["scope"] not in principal.scopes:
                raise Denied("Operation unavailable")
            if row["expires"] <= now and row["status"] in ACTIVE_STATES:
                self.sweep_expired_locked(now, row["device"])
                row = self.db.execute("SELECT * FROM operations WHERE id=? AND owner=?", (operation, principal.subject)).fetchone()
            self.require(principal.subject, row["device"], self.operation_capability(row), freshness)
            data = json.loads(row["result"]) if row["result"] else {}
            for capability in data.get("evidence_capabilities", []):
                if "kotsafe:" + capability not in principal.scopes:
                    raise Denied("Evidence scope revoked")
                self.require(principal.subject, row["device"], capability, freshness)
            if not self.token_active(principal.subject, principal.claims["jti"]) or not self.token_active(row["owner"], row["token_jti"]):
                raise Denied("Authorization revoked")
            transitions = [
                {
                    "operation_id": t["operation_id"],
                    "request_id": t["request_id"],
                    "device_id": t["device_id"],
                    "action": t["action"],
                    "previous_state": t["previous_state"],
                    "new_state": t["new_state"],
                    "timestamp": t["timestamp"],
                    "expires_at": t["expires_at"],
                    "error_code": t["error_code"],
                    "diagnostic_message": t["diagnostic_message"],
                }
                for t in self.db.execute(
                    "SELECT * FROM operation_transitions WHERE operation_id=? ORDER BY seq ASC",
                    (operation,)).fetchall()
            ]
            status = "CANCELLED" if row["status"] == "CANCELED" else row["status"]
            return {"operation_id": row["id"], "request_id": row["idem"],
                    "device_id": row["device"], "action": row["action"],
                    "status": status, "created_at": row["created"], "expires_at": row["expires"],
                    "error_code": row["error_code"], "diagnostic_message": row["diagnostic_message"],
                    "transitions": transitions,
                    "data": json.loads(row["result"]) if row["result"] and status == "SUCCEEDED" else None,
                    "outcome": json.loads(row["result"]) if row["result"] and status != "SUCCEEDED" else None,
                    "untrusted_device_data": True}
        return self.transaction(read_op)

    def prune(self):
        def run():
            now = int(self.clock())
            self.sweep_expired_locked(now)
            self.db.execute("DELETE FROM operations WHERE expires<?", (now - 86400,))
            self.db.execute("DELETE FROM audit WHERE at<?", (now - 30 * 86400,))
            self.db.execute("DELETE FROM revoked WHERE expires<=?", (now,))
            self.db.execute("DELETE FROM budgets WHERE window<?", (now // 60 - 1440,))
            self.db.execute("DELETE FROM daily_probe_budgets WHERE day<?", (now // 86400 - 1,))
            self.db.execute("DELETE FROM connect_sessions WHERE expires<=? OR used=1", (now,))
            self.db.execute("DELETE FROM oauth_codes WHERE expires<=? OR used=1", (now,))
            self.db.execute("DELETE FROM oauth_refresh_tokens WHERE expires<=? OR revoked=1", (now,))
        self.transaction(run)
