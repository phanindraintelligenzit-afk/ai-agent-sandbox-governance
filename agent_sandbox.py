from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
import uuid
import json

@dataclass
class PolicyRule:
    path: str
    permission: str  # "allow" or "deny"
    operations: List[str] = field(default_factory=lambda: ["read", "write", "execute"])

@dataclass
class NetworkRule:
    host: str
    port: int = 443
    permission: str = "allow"

@dataclass
class Policy:
    name: str
    version: str = "1.0"
    filesystem_rules: List[PolicyRule] = field(default_factory=list)
    network_rules: List[NetworkRule] = field(default_factory=list)
    allowed_commands: List[str] = field(default_factory=list)
    denied_commands: List[str] = field(default_factory=list)
    max_execution_time: int = 300  # seconds
    max_memory_mb: int = 256

    @classmethod
    def from_yaml(cls, path: str) -> "Policy":
        """Load policy from YAML file."""
        # Simplified - in real impl, use pyyaml
        return cls(name="loaded", version="1.0")

@dataclass
class AuditEvent:
    session_id: str
    action: str
    allowed: bool
    reason: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": str(uuid.uuid4()),
            "session_id": self.session_id,
            "timestamp": None,  # Set by store
            "action": self.action,
            "allowed": self.allowed,
            "reason": self.reason,
            "metadata": json.dumps(self.metadata or {})
        }

@dataclass
class ExecutionResult:
    session_id: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    violations: List[str] = field(default_factory=list)
    audit_log: List[AuditEvent] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return len(self.violations) == 0


class Sandbox:
    """Policy enforcement and execution wrapper for AI agents."""

    def __init__(self, policy: Policy):
        self.policy = policy
        self.session_id = str(uuid.uuid4())
        self._audit: List[AuditEvent] = []

    def check_action(self, action: str, target: str) -> tuple[bool, Optional[str]]:
        """Check if an action is allowed by policy. Returns (allowed, reason)."""
        # Check denied commands first
        for cmd in self.policy.denied_commands:
            if target.startswith(cmd):
                return False, f"Command '{cmd}' is explicitly denied by policy '{self.policy.name}'"

        # Check filesystem rules
        for rule in self.policy.filesystem_rules:
            if target.startswith(rule.path):
                if rule.permission == "deny" and action in rule.operations:
                    return False, f"Access to '{target}' denied by policy"

        # Check network rules
        for rule in self.policy.network_rules:
            if rule.permission == "deny" and rule.host in target:
                return False, f"Network access to '{target}' denied"

        return True, None

    def run(self, command: str, **kwargs) -> ExecutionResult:
        """Run a command within policy boundaries."""
        # Pre-execution policy check
        allowed, reason = self.check_action("execute", command)
        event = AuditEvent(
            session_id=self.session_id,
            action=f"execute: {command}",
            allowed=allowed,
            reason=reason
        )
        self._audit.append(event)

        if not allowed:
            result = ExecutionResult(
                session_id=self.session_id,
                stderr=reason or "Policy violation",
                exit_code=1,
                violations=[reason or "Policy violation"],
                audit_log=self._audit
            )
            return result

        # Simulated execution (real impl would use subprocess with restrictions)
        result = ExecutionResult(
            session_id=self.session_id,
            stdout=f"[SANDBOXED] Would execute: {command}",
            exit_code=0,
            audit_log=self._audit
        )
        return result

    def get_audit_log(self) -> List[AuditEvent]:
        return list(self._audit)

    def export_audit_json(self) -> str:
        return json.dumps([e.to_dict() for e in self._audit], indent=2)
