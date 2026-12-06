from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator

Id = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")]
Key = Annotated[str, Field(min_length=16, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")]
Action = Literal["get_device_status", "get_traffic_summary", "run_local_analysis",
                 "get_security_report", "get_diagnostics", "list_exit_nodes",
                 "set_firewall_state", "set_vpn_state", "start_scan", "probe_exit_nodes", "recommend_exit_node"]

CAPABILITIES = frozenset(("status", "traffic", "local_ai", "reports", "diagnostics",
                         "firewall", "vpn", "exit_nodes", "scans", "threat_intelligence",
                         "dns", "app_policies", "capture_tools", "automation", "quarantine"))
SCOPES = frozenset("kotsafe:" + name for name in CAPABILITIES)
ACTION_CAPABILITY = dict(zip(
    ("get_device_status", "get_traffic_summary", "run_local_analysis", "get_security_report",
     "get_diagnostics", "list_exit_nodes", "set_firewall_state", "set_vpn_state", "start_scan", "probe_exit_nodes", "recommend_exit_node"),
    ("status", "traffic", "local_ai", "reports", "diagnostics", "exit_nodes", "firewall", "vpn", "scans", "exit_nodes", "exit_nodes")
))
READ_ACTIONS = frozenset(("get_device_status", "get_traffic_summary", "get_security_report",
                          "get_diagnostics", "list_exit_nodes", "recommend_exit_node"))


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Enroll(StrictModel):
    code: Key


class Poll(StrictModel):
    permissions: list[str] = Field(max_length=15)
    supported_actions: list[Action] = Field(max_length=11)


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


class Result(StrictModel):
    operation_id: Id
    status: Literal["SUCCEEDED", "FAILED", "DENIED", "UNSUPPORTED", "UNKNOWN"]
    data: dict = Field(default_factory=dict)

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

    def for_action(self, action: str) -> dict:
        data = self.model_dump(exclude_none=True)
        expected = {"enabled"} if action in ("set_firewall_state", "set_vpn_state") else (
            {"question"} if action == "run_local_analysis" else (
                {"goal"} if action == "recommend_exit_node" else set()))
        if set(data) != expected:
            raise ValueError("Arguments do not match the selected action")
        if "question" in data and not data["question"].strip():
            raise ValueError("Question must not be blank")
        return data


class Denied(Exception):
    """A deliberately non-disclosing authorization or capability failure."""


class Limited(Exception):
    """A resource budget or command capacity was reached."""
