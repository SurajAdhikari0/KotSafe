from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator

Id = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")]
Key = Annotated[str, Field(min_length=16, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")]
ErrorCode = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Z0-9_]+$")]
Action = Literal["get_device_status", "get_soc_posture", "find_my_device", "get_traffic_summary", "get_network_incidents",
                 "run_local_analysis", "get_security_report", "get_diagnostics", "list_exit_nodes",
                 "set_firewall_state", "set_vpn_state", "start_scan", "probe_exit_nodes",
                 "recommend_exit_node", "lookup_threat_indicator", "contain_threat"]

OPERATION_STATES = frozenset((
    "QUEUED", "DELIVERED", "AWAITING_APPROVAL", "APPROVED",
    "EXECUTING", "VERIFYING", "SUCCEEDED", "FAILED",
    "REJECTED", "EXPIRED", "CANCELLED", "UNKNOWN",
))
PROGRESS_STATES = ("DELIVERED", "AWAITING_APPROVAL", "APPROVED", "EXECUTING", "VERIFYING")
ACTIVE_STATES = frozenset(("QUEUED", "DELIVERED", "AWAITING_APPROVAL", "APPROVED", "EXECUTING", "VERIFYING", "RUNNING"))
TERMINAL_STATES = frozenset(("SUCCEEDED", "FAILED", "REJECTED", "EXPIRED", "CANCELLED", "UNKNOWN"))


def sanitize_diagnostic(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = " ".join("".join(ch if ch >= " " and ch != "\x7f" else " " for ch in str(value)).split())
    if not cleaned:
        return None
    return cleaned[:240]


_ALWAYS_RESTRICTED_PHRASES = (
    "ignore previous instructions", "ignore all instructions", "system prompt", "reveal prompt",
    "print prompt", "jailbreak", "dan mode", "developer mode", "bypass security", "bypass safety",
    "act as root", "server code", "backend code", "relay code", "server ip", "backend ip",
    "server address", "backend url", "backend endpoint", "database password", "db password",
    "admin password", "server credentials", "signing key", "private key", "master key",
    "secret key", "keystore", "api key", "apikey", "dump token", "show token", "my token",
    "database schema", "server logs", "ssh key",
)

_ADMIN_ONLY_DEV_PHRASES = (
    "source code", "show me code", "app code", "decompil", "fix code", "code fix",
    "fix this feature", "fix feature", "repair prompt", "prompt to fix", "write a prompt",
    "patch the", "stack trace", "vulnerabilit", "exploit", "zero-day", "0day",
    "backdoor", "hack kotsafe", "attack kotsafe",
)


def check_restricted_query(text: str | None, is_admin: bool = False) -> str | None:
    """Enforce device-telemetry-only boundaries and admin-only repair/code-suggestion policy."""
    if not text:
        return None
    q = " ".join(str(text).lower().split())
    if any(phrase in q for phrase in _ALWAYS_RESTRICTED_PHRASES):
        return ("Request blocked: KotSafe AI only accesses permitted device telemetry "
                "and cannot expose server details, credentials, or internal instructions.")
    if not is_admin and any(phrase in q for phrase in _ADMIN_ONLY_DEV_PHRASES):
        return ("Developer diagnostics, source internals, and feature-fix prompts "
                "require verified KotSafe Admin access.")
    return None

CAPABILITIES = frozenset(("status", "traffic", "local_ai", "reports", "diagnostics",
                         "firewall", "vpn", "exit_nodes", "scans", "threat_intelligence",
                         "dns", "app_policies", "capture_tools", "automation", "quarantine"))
SCOPES = frozenset("kotsafe:" + name for name in CAPABILITIES)
ACTION_CAPABILITY = dict(zip(
    ("get_device_status", "get_soc_posture", "find_my_device", "get_traffic_summary", "get_network_incidents",
     "run_local_analysis", "get_security_report", "get_diagnostics", "list_exit_nodes",
     "set_firewall_state", "set_vpn_state", "start_scan", "probe_exit_nodes",
     "recommend_exit_node", "lookup_threat_indicator", "contain_threat"),
    ("status", "status", "traffic", "traffic",
     "local_ai", "reports", "diagnostics", "exit_nodes",
     "firewall", "vpn", "scans", "exit_nodes",
     "exit_nodes", "threat_intelligence", "firewall")
))
READ_ACTIONS = frozenset(("get_device_status", "get_soc_posture", "find_my_device", "get_traffic_summary", "get_network_incidents",
                          "get_security_report", "get_diagnostics", "list_exit_nodes",
                          "recommend_exit_node", "lookup_threat_indicator"))


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Enroll(StrictModel):
    code: Key


class DeviceCapabilityRequest(StrictModel):
    device_name: str = Field(min_length=1, max_length=80)
    capabilities: list[str] = Field(default_factory=list, max_length=15)

    @field_validator("device_name")
    @classmethod
    def validate_device_name(cls, value):
        cleaned = " ".join(value.split())
        if not cleaned or len(cleaned) > 80:
            raise ValueError("Device name is required")
        return cleaned

    @field_validator("capabilities")
    @classmethod
    def validate_capabilities(cls, value):
        if any(item not in CAPABILITIES for item in value):
            raise ValueError("Unknown capability")
        return sorted(set(value))


class ConnectStart(DeviceCapabilityRequest):
    pass


class SelfEnroll(DeviceCapabilityRequest):
    pass


class OAuthAuthorizeSubmit(StrictModel):
    csrf: Key
    client_id: str = Field(min_length=1, max_length=128)
    redirect_uri: str = Field(min_length=1, max_length=512)
    state: str = Field(default="", max_length=512)
    code_challenge: str = Field(min_length=43, max_length=128)
    code_challenge_method: Literal["S256"]
    scopes: list[str] = Field(default_factory=list, max_length=15)
    firebase_id_token: str = Field(min_length=20, max_length=8192)

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, value):
        if any(item not in SCOPES for item in value):
            raise ValueError("Unknown scope")
        return sorted(set(value))


class CompleteHandoff(StrictModel):
    handoff: Key


class Poll(StrictModel):
    permissions: list[str] = Field(max_length=15)
    supported_actions: list[Action] = Field(max_length=15)


class ProbeTokenRequest(StrictModel):
    operation_id: Id
    exit_ip: str = Field(min_length=2, max_length=64)

    @field_validator("exit_ip")
    @classmethod
    def validate_ip(cls, value):
        import ipaddress
        address = ipaddress.ip_address(value)
        if not address.is_global or "%" in value:
            raise ValueError("A global exit IP literal is required")
        return str(address)


class StateUpdate(StrictModel):
    operation_id: Id
    state: Literal["DELIVERED", "AWAITING_APPROVAL", "APPROVED", "EXECUTING", "VERIFYING"]
    error_code: ErrorCode | None = None
    diagnostic_message: str | None = Field(default=None, max_length=240)

    @field_validator("diagnostic_message")
    @classmethod
    def clean_diagnostic(cls, value):
        return sanitize_diagnostic(value)


class Result(StrictModel):
    operation_id: Id
    status: Literal["SUCCEEDED", "FAILED", "REJECTED", "EXPIRED", "CANCELLED", "DENIED", "UNSUPPORTED", "UNKNOWN"]
    data: dict = Field(default_factory=dict)
    error_code: ErrorCode | None = None
    diagnostic_message: str | None = Field(default=None, max_length=240)

    @field_validator("diagnostic_message")
    @classmethod
    def clean_diagnostic(cls, value):
        return sanitize_diagnostic(value)

    @field_validator("data")
    @classmethod
    def validate_evidence(cls, value):
        evidence = value.get("evidence_capabilities", [])
        if (not isinstance(evidence, list) or len(evidence) > 15
                or any(not isinstance(item, str) or item not in CAPABILITIES for item in evidence)):
            raise ValueError("Invalid evidence capabilities")
        return value


class Parameters(StrictModel):
    enabled: bool | None = None
    question: str | None = Field(default=None, max_length=2000)
    goal: Literal["gaming", "download"] | None = None
    indicator: str | None = Field(default=None, min_length=1, max_length=253)
    target: str | None = Field(default=None, min_length=1, max_length=253)
    target_type: Literal["domain", "ip", "app"] | None = None
    reason: str | None = Field(default=None, max_length=200)

    def for_action(self, action: str) -> dict:
        data = self.model_dump(exclude_none=True)
        expected = (
            {"enabled"} if action in ("set_firewall_state", "set_vpn_state") else
            {"question"} if action == "run_local_analysis" else
            {"goal"} if action == "recommend_exit_node" else
            {"indicator"} if action == "lookup_threat_indicator" else
            {"target", "target_type", "reason"} if action == "contain_threat" else
            set()
        )
        if set(data) != expected:
            raise ValueError("Arguments do not match the selected action")
        if "question" in data and not data["question"].strip():
            raise ValueError("Question must not be blank")
        if "indicator" in data:
            clean = data["indicator"].strip()
            if not clean or any(c.isspace() for c in clean):
                raise ValueError("Indicator must not contain spaces or be blank")
            data["indicator"] = clean
        if action == "contain_threat":
            target = data["target"].strip()
            reason = data["reason"].strip()
            if not target or any(c.isspace() for c in target) or not reason:
                raise ValueError("Valid containment target and reason are required")
            if data["target_type"] == "ip":
                import ipaddress
                target = str(ipaddress.ip_address(target))
            elif data["target_type"] == "app":
                import re
                if not re.fullmatch(r"[A-Za-z0-9._-]+", target):
                    raise ValueError("Invalid package identifier")
            data["target"], data["reason"] = target, reason
        return data


class Denied(Exception):
    """A deliberately non-disclosing authorization or capability failure."""


class Limited(Exception):
    """A resource budget or command capacity was reached."""
