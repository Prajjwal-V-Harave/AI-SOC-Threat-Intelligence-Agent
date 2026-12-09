"""System-event rules."""
from __future__ import annotations

import re

from app.core.enums import LogType, Severity
from app.detection.base import Rule, SeverityBuilder, fmt_ts, group_by

PRIVESC_WINDOW = 1800
_PRIV_GROUP = re.compile(r"administrators|domain admins|\bwheel\b|\bsudo\b|\broot\b|enterprise admins", re.I)
_SUDO_ROOT = re.compile(r"USER=root", re.I)


def _kind(e) -> str | None:
    et = (e.event_type or "").lower()
    msg = e.message or ""
    if et == "sudo" and _SUDO_ROOT.search(msg):
        return "sudo_to_root"
    if et == "account_created":
        return "account_created"
    if et == "group_member_added" and _PRIV_GROUP.search(msg):
        return "privileged_group_added"
    return None


class PrivilegeEscalationRule(Rule):
    id = "privilege_escalation"
    name = "Privilege escalation sequence"
    category = "Privilege Escalation"
    log_types = (LogType.SYSTEM,)
    mitre = ["T1548 Abuse Elevation Control Mechanism", "T1136 Create Account", "T1098 Account Manipulation"]

    def evaluate(self, events):
        sys_events = [e for e in events if e.log_type == LogType.SYSTEM and e.username and _kind(e)]
        out = []
        for user, evs in group_by(sys_events, lambda e: e.username).items():
            i = 0
            while i < len(evs):
                window = [e for e in evs[i:] if (e.timestamp - evs[i].timestamp).total_seconds() <= PRIVESC_WINDOW]
                kinds = {_kind(e) for e in window}
                if len(kinds) >= 2:
                    sev = SeverityBuilder(Severity.HIGH, f"'{user}' performed {len(kinds)} distinct privilege-related actions within {PRIVESC_WINDOW // 60} minutes")
                    if "privileged_group_added" in kinds and len(kinds) >= 3:
                        sev.escalate("Sudo-to-root, account creation and privileged-group addition all occurred in sequence")
                    reasoning = (
                        f"User '{user}' performed: {', '.join(sorted(kinds))} between {fmt_ts(window[0].timestamp)} and "
                        f"{fmt_ts(window[-1].timestamp)} (rule: >= 2 distinct privilege actions by one user within {PRIVESC_WINDOW}s). "
                        "A single action alone (e.g. one sudo) is not flagged."
                    )
                    out.append(self.finding(
                        events=window, sev=sev,
                        threshold={"distinct_actions": 2, "window_seconds": PRIVESC_WINDOW},
                        observed={"actions": sorted(kinds), "events": len(window), "hosts": sorted({e.host for e in window if e.host})},
                        reasoning=reasoning, entity=f"user:{user}", src_ip=None, username=user,
                    ))
                    i += len(window)
                else:
                    i += 1
        return out
