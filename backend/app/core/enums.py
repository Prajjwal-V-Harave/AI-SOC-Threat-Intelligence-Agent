"""Shared enumerations. String-valued so they serialise cleanly to JSON and the DB."""
from enum import Enum


class Severity(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def escalate(self, levels: int = 1) -> "Severity":
        """Return a severity `levels` steps higher, capped at Critical."""
        order = list(_SEVERITY_RANK)
        return order[min(self.rank + levels, len(order) - 1)]

    def de_escalate(self, levels: int = 1) -> "Severity":
        """Return a severity `levels` steps lower, floored at Low."""
        order = list(_SEVERITY_RANK)
        return order[max(self.rank - levels, 0)]


_SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class IncidentStatus(str, Enum):
    OPEN = "Open"
    INVESTIGATING = "Investigating"
    RESOLVED = "Resolved"
    FALSE_POSITIVE = "False Positive"


class LogType(str, Enum):
    AUTH = "auth"
    FIREWALL = "firewall"
    NETWORK = "network"
    SYSTEM = "system"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    ALLOW = "allow"
    DENY = "deny"
    OTHER = "other"


class AnalysisMode(str, Enum):
    GEMINI = "gemini"
    MOCK = "mock"
