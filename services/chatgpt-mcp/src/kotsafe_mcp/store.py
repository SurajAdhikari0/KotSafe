"""Single-process pilot store. Every query involving a user is explicitly owner scoped."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
import uuid

from .contracts import ACTION_CAPABILITY, CAPABILITIES, Denied, Limited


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
          CREATE TABLE IF NOT EXISTS owners (subject TEXT PRIMARY KEY, enabled INTEGER NOT NULL, account_id TEXT NOT NULL DEFAULT '');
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
            result TEXT, UNIQUE(owner,device,idem));
          CREATE INDEX IF NOT EXISTS pending ON operations(device,status,created);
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
        """)
        if "account_id" not in {row["name"] for row in self.db.execute("PRAGMA table_info(owners)")}:
            self.db.execute("ALTER TABLE owners ADD COLUMN account_id TEXT NOT NULL DEFAULT ''")
            self.db.execute("UPDATE owners SET enabled=0")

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

    def set_owner(self, subject, enabled, account_id=None):
        def run():
            if account_id is None:
                self.db.execute("UPDATE owners SET enabled=? WHERE subject=?", (int(enabled), subject))
            else:
                if not isinstance(account_id, str) or not 1 <= len(account_id) <= 128:
                    raise ValueError("A verified Firebase UID is required")
                old = self.db.execute("SELECT account_id FROM owners WHERE subject=?", (subject,)).fetchone()
                if old and old[0] != account_id:
                    self.db.execute("UPDATE devices SET active=0,token=NULL,bootstrap=NULL,permissions='[]' WHERE owner=?", (subject,))
                    self.db.execute("UPDATE operations SET status='CANCELED',result=NULL WHERE owner=? AND status='QUEUED'", (subject,))
                self.db.execute("INSERT INTO owners VALUES(?,?,?) ON CONFLICT(subject) DO UPDATE SET enabled=excluded.enabled,account_id=excluded.account_id",
                                (subject, int(enabled), account_id))
        self.transaction(run)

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
        with self.lock:
            self.db.execute("UPDATE devices SET active=0,token=NULL,bootstrap=NULL,permissions='[]' WHERE id=?", (device,))
            self.db.execute("UPDATE operations SET status='CANCELED',result=NULL WHERE device=? AND status='QUEUED'", (device,))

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

    def submit(self, principal, device, action, arguments, idem, freshness, ttl):
        capability = ACTION_CAPABILITY[action]
        scope = "kotsafe:" + capability
        if scope not in principal.scopes:
            raise Denied("Required OAuth scope is missing")
        def run():
            if not self.token_active(principal.subject, principal.claims["jti"]):
                raise Denied("Authorization revoked")
            row = self.require(principal.subject, device, capability, freshness)
            if action not in json.loads(row["supported"]):
                raise Denied("Operation unsupported by this device")
            args = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
            existing = self.db.execute("SELECT * FROM operations WHERE owner=? AND device=? AND idem=?",
                                       (principal.subject, device, idem)).fetchone()
            if existing:
                previous_args = json.loads(existing["arguments"])
                if existing["action"] == "run_local_analysis":
                    previous_args.pop("evidence_capabilities", None)
                if existing["action"] != action or previous_args != arguments:
                    raise Denied("Idempotency key conflicts with an existing operation")
                return {"operation_id": existing["id"], "status": existing["status"]}
            if action == "probe_exit_nodes":
                # After ownership checks and retry deduplication, within this atomic admission transaction.
                name = "probe:" + device
                window = int(self.clock()) // 60
                budget = self.db.execute("SELECT window,count FROM budgets WHERE name=?", (name,)).fetchone()
                if budget and budget[0] == window and budget[1] >= 1:
                    raise Limited("Exit probes are limited to one per device per minute")
                self.db.execute("INSERT OR REPLACE INTO budgets VALUES(?,?,1)", (name, window))
            count = self.db.execute("SELECT count(*) FROM operations WHERE device=? AND status IN ('QUEUED','RUNNING') AND expires>?",
                                    (device, int(self.clock()))).fetchone()[0]
            if count >= 4:
                raise Limited("Device command queue is full")
            now = int(self.clock())
            op = uuid.uuid4().hex
            # Analysis can use evidence only if the OAuth scope, operator grant and local toggle all allow it.
            if action == "run_local_analysis":
                evidence = set(json.loads(row["permissions"])) & set(json.loads(row["grant_permissions"]))
                evidence &= {scope.removeprefix("kotsafe:") for scope in principal.scopes}
                delivery_args = {**arguments, "evidence_capabilities": sorted(evidence & {"status", "reports"})}
                args = json.dumps(delivery_args, sort_keys=True, separators=(",", ":"))
            self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
                (op, principal.subject, device, action, args, scope, idem, principal.claims["jti"],
                 principal.expires_at, "QUEUED", now, min(now + ttl, principal.expires_at),))
            self.audit(principal.subject, action, op, "QUEUED")
            return {"operation_id": op, "status": "QUEUED"}
        return self.transaction(run)

    def poll(self, device, permissions, supported):
        if not set(permissions) <= CAPABILITIES:
            raise Denied("Unknown permission")
        def run():
            now = int(self.clock())
            self.db.execute("UPDATE devices SET seen=?,permissions=?,supported=? WHERE id=? AND active=1",
                            (now, json.dumps(sorted(set(permissions))), json.dumps(sorted(set(supported))), device))
            self.db.execute("UPDATE operations SET status=CASE WHEN status='RUNNING' THEN 'UNKNOWN' ELSE 'EXPIRED' END WHERE device=? AND expires<=? AND status IN ('QUEUED','RUNNING')", (device, now))
            if self.db.execute("SELECT 1 FROM operations WHERE device=? AND status='RUNNING'", (device,)).fetchone():
                return {"command": None, "poll_after_seconds": 30}
            rows = self.db.execute("SELECT * FROM operations WHERE device=? AND status='QUEUED' ORDER BY created LIMIT 4", (device,)).fetchall()
            for row in rows:
                try:
                    self.require(row["owner"], device, ACTION_CAPABILITY[row["action"]], 75)
                    if not self.token_active(row["owner"], row["token_jti"]) or row["token_expires"] <= now:
                        raise Denied("Authorization revoked")
                    if row["action"] not in supported:
                        raise Denied("Unsupported")
                except Denied:
                    self.db.execute("UPDATE operations SET status='DENIED',result=NULL WHERE id=?", (row["id"],))
                    continue
                self.db.execute("UPDATE operations SET status='RUNNING' WHERE id=? AND status='QUEUED'", (row["id"],))
                return {"command": {"operation_id": row["id"], "action": row["action"],
                                    "parameters": json.loads(row["arguments"]), "expires_at": row["expires"]},
                        "poll_after_seconds": 30}
            return {"command": None, "poll_after_seconds": 30}
        return self.transaction(run)

    def finish(self, device, operation, status, data):
        encoded = json.dumps(data, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode()) > 16384:
            raise Limited("Result exceeds 16 KiB")
        def run():
            row = self.db.execute("SELECT * FROM operations WHERE id=? AND device=?", (operation, device)).fetchone()
            if not row or row["status"] != "RUNNING" or row["expires"] <= int(self.clock()):
                raise Denied("Operation is not accepting a result")
            self.require(row["owner"], device, ACTION_CAPABILITY[row["action"]], 120)
            for capability in data.get("evidence_capabilities", []):
                if capability not in CAPABILITIES: raise Denied("Invalid evidence scope")
                self.require(row["owner"], device, capability, 120)
            if not self.token_active(row["owner"], row["token_jti"]):
                raise Denied("Authorization revoked")
            self.db.execute("UPDATE operations SET status=?,result=? WHERE id=?", (status, encoded, operation))
            self.audit(row["owner"], row["action"], operation, status)
        self.transaction(run)

    def claim_probe_token(self, device, operation):
        def run():
            row = self.db.execute("SELECT * FROM operations WHERE id=? AND device=?", (operation, device)).fetchone()
            now = int(self.clock())
            if (not row or row["action"] != "probe_exit_nodes" or row["status"] != "RUNNING"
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
        with self.lock:
            row = self.db.execute("SELECT * FROM operations WHERE id=? AND owner=?", (operation, principal.subject)).fetchone()
            if not row or row["scope"] not in principal.scopes:
                raise Denied("Operation unavailable")
            self.require(principal.subject, row["device"], ACTION_CAPABILITY[row["action"]], freshness)
            data = json.loads(row["result"]) if row["result"] else {}
            for capability in data.get("evidence_capabilities", []):
                if "kotsafe:" + capability not in principal.scopes: raise Denied("Evidence scope revoked")
                self.require(principal.subject, row["device"], capability, freshness)
            if not self.token_active(principal.subject, principal.claims["jti"]) or not self.token_active(row["owner"], row["token_jti"]):
                raise Denied("Authorization revoked")
            status = row["status"]
            if row["expires"] <= int(self.clock()) and status in ("QUEUED", "RUNNING"):
                status = "EXPIRED" if status == "QUEUED" else "UNKNOWN"
            return {"operation_id": row["id"], "device_id": row["device"], "action": row["action"],
                    "status": status, "created_at": row["created"],
                    "data": json.loads(row["result"]) if row["result"] and status == "SUCCEEDED" else None,
                    "outcome": json.loads(row["result"]) if row["result"] and status != "SUCCEEDED" else None,
                    "untrusted_device_data": True}

    def prune(self):
        with self.lock:
            now = int(self.clock())
            self.db.execute("DELETE FROM operations WHERE expires<?", (now - 86400,))
            self.db.execute("DELETE FROM audit WHERE at<?", (now - 30 * 86400,))
            self.db.execute("DELETE FROM revoked WHERE expires<=?", (now,))
            self.db.execute("DELETE FROM budgets WHERE window<?", (now // 60 - 1440,))
            self.db.execute("DELETE FROM daily_probe_budgets WHERE day<?", (now // 86400 - 1,))
