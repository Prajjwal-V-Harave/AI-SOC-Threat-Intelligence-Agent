from app.detection.rules.auth import (
    BruteForceRule, PasswordSprayingRule, RepeatedFailedLoginRule, SuccessAfterFailuresRule, UnusualAuthRule,
)
from app.detection.rules.network import PortScanRule, SuspiciousIPRule, UnusualTrafficRule
from app.detection.rules.system import PrivilegeEscalationRule

ALL_RULES = [
    BruteForceRule(), SuccessAfterFailuresRule(), RepeatedFailedLoginRule(), PasswordSprayingRule(),
    UnusualAuthRule(), PortScanRule(), SuspiciousIPRule(), UnusualTrafficRule(), PrivilegeEscalationRule(),
]
