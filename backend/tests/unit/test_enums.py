from app.core.enums import IncidentStatus, Severity


def test_severity_ordering():
    assert Severity.LOW.rank < Severity.MEDIUM.rank < Severity.HIGH.rank < Severity.CRITICAL.rank


def test_escalate_and_cap():
    assert Severity.LOW.escalate() == Severity.MEDIUM
    assert Severity.HIGH.escalate() == Severity.CRITICAL
    assert Severity.CRITICAL.escalate() == Severity.CRITICAL
    assert Severity.LOW.escalate(5) == Severity.CRITICAL


def test_de_escalate_and_floor():
    assert Severity.CRITICAL.de_escalate() == Severity.HIGH
    assert Severity.LOW.de_escalate() == Severity.LOW


def test_incident_status_values():
    assert {s.value for s in IncidentStatus} == {"Open", "Investigating", "Resolved", "False Positive"}
