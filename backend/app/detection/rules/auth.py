"""Authentication rules."""
from __future__ import annotations

from datetime import timedelta

from app.core.enums import LogType, Outcome, Severity
from app.detection.base import (
    Finding, Rule, SeverityBuilder, find_bursts, fmt_ts, group_by, is_external_ip,
)

BRUTE_FORCE_FAILURES = 10
BRUTE_FORCE_WINDOW = 300
REPEATED_FAILURES = 5
REPEATED_WINDOW = 600
SUCCESS_AFTER_WINDOW = 600
SPRAY_USERS = 5
SPRAY_WINDOW = 600
BUSINESS_START_HOUR = 7   # UTC, inclusive
BUSINESS_END_HOUR = 19    # UTC, exclusive


def _auth(events):
    return [e for e in events if e.log_type == LogType.AUTH]


def _failures(events):
    return [e for e in _auth(events) if e.outcome == Outcome.FAILURE]


def _successes(events):
    return [e for e in _auth(events) if e.outcome == Outcome.SUCCESS]


def _success_after(successes_by_pair, pair, after, within_seconds):
    for s in successes_by_pair.get(pair, []):
        if after < s.timestamp <= after + timedelta(seconds=within_seconds):
            return s
    return None


class BruteForceRule(Rule):
    id = "brute_force"
    name = "Brute-force login attempts"
    category = "Credential Access"
    log_types = (LogType.AUTH,)
    mitre = ["T1110 Brute Force"]

    def evaluate(self, events):
        fails = group_by(_failures(events), lambda e: (e.src_ip, e.username))
        succ = group_by(_successes(events), lambda e: (e.src_ip, e.username))
        out: list[Finding] = []
        for (ip, user), evs in fails.items():
            for burst in find_bursts(evs, BRUTE_FORCE_WINDOW, BRUTE_FORCE_FAILURES):
                sev = SeverityBuilder(Severity.HIGH, f"{len(burst)} failed logins for one account from one source meets the brute-force threshold")
                hit = _success_after(succ, (ip, user), burst[-1].timestamp, SUCCESS_AFTER_WINDOW)
                evidence = list(burst)
                if hit:
                    sev.escalate(f"A successful login for '{user}' from the same IP followed within {SUCCESS_AFTER_WINDOW // 60} minutes: the account is likely compromised")
                    evidence.append(hit)
                elif is_external_ip(ip):
                    sev.escalate("Source IP is external to the organisation")
                reasoning = (
                    f"{len(burst)} failed logins for '{user}' from {ip} between {fmt_ts(burst[0].timestamp)} and "
                    f"{fmt_ts(burst[-1].timestamp)} (rule: >= {BRUTE_FORCE_FAILURES} failures within {BRUTE_FORCE_WINDOW}s)."
                    + (f" A successful login followed at {fmt_ts(hit.timestamp)}." if hit else "")
                )
                out.append(self.finding(
                    events=evidence, sev=sev,
                    threshold={"failures": BRUTE_FORCE_FAILURES, "window_seconds": BRUTE_FORCE_WINDOW},
                    observed={"failures": len(burst), "followed_by_success": bool(hit),
                              "duration_seconds": int((burst[-1].timestamp - burst[0].timestamp).total_seconds())},
                    reasoning=reasoning, entity=f"{ip}|{user}", src_ip=ip, username=user,
                ))
        return out


class SuccessAfterFailuresRule(Rule):
    id = "success_after_failures"
    name = "Successful login after repeated failures"
    category = "Credential Access"
    log_types = (LogType.AUTH,)
    mitre = ["T1110 Brute Force", "T1078 Valid Accounts"]

    def evaluate(self, events):
        fails = group_by(_failures(events), lambda e: (e.src_ip, e.username))
        succ = group_by(_successes(events), lambda e: (e.src_ip, e.username))
        out: list[Finding] = []
        for pair, evs in fails.items():
            ip, user = pair
            for burst in find_bursts(evs, REPEATED_WINDOW, REPEATED_FAILURES):
                hit = _success_after(succ, pair, burst[-1].timestamp, SUCCESS_AFTER_WINDOW)
                if not hit:
                    continue
                external = is_external_ip(ip)
                sev = SeverityBuilder(
                    Severity.HIGH if external else Severity.MEDIUM,
                    f"A login succeeded right after {len(burst)} failures for the same account and IP"
                    + (" (external source)" if external else " (internal source: lower base severity)"),
                )
                if len(burst) >= BRUTE_FORCE_FAILURES:
                    sev.escalate(f"Failure count ({len(burst)}) reaches brute-force level ({BRUTE_FORCE_FAILURES}+): password probably guessed")
                else:
                    sev.note(f"Failure count ({len(burst)}) is below the brute-force level of {BRUTE_FORCE_FAILURES}")
                reasoning = (
                    f"'{user}' logged in successfully from {ip} at {fmt_ts(hit.timestamp)}, "
                    f"{int((hit.timestamp - burst[-1].timestamp).total_seconds())}s after {len(burst)} failed attempts "
                    f"(rule: >= {REPEATED_FAILURES} failures within {REPEATED_WINDOW}s then a success within {SUCCESS_AFTER_WINDOW}s)."
                )
                out.append(self.finding(
                    events=list(burst) + [hit], sev=sev,
                    threshold={"failures": REPEATED_FAILURES, "window_seconds": REPEATED_WINDOW,
                               "success_within_seconds": SUCCESS_AFTER_WINDOW},
                    observed={"failures": len(burst), "success_event_id": hit.id},
                    reasoning=reasoning, entity=f"{ip}|{user}", src_ip=ip, username=user,
                ))
        return out


class RepeatedFailedLoginRule(Rule):
    id = "repeated_failed_login"
    name = "Repeated failed logins"
    category = "Credential Access"
    log_types = (LogType.AUTH,)
    mitre = ["T1110 Brute Force"]

    def evaluate(self, events):
        fails = group_by(_failures(events), lambda e: (e.src_ip, e.username))
        out: list[Finding] = []
        for (ip, user), evs in fails.items():
            for burst in find_bursts(evs, REPEATED_WINDOW, REPEATED_FAILURES):
                if len(burst) >= BRUTE_FORCE_FAILURES:
                    continue  # reported by the brute-force rule instead
                sev = SeverityBuilder(Severity.MEDIUM, f"{len(burst)} failed logins for one account from one source")
                if is_external_ip(ip):
                    sev.escalate("Source IP is external to the organisation")
                reasoning = (
                    f"{len(burst)} failed logins for '{user}' from {ip} within {fmt_ts(burst[0].timestamp)} - "
                    f"{fmt_ts(burst[-1].timestamp)} (rule: {REPEATED_FAILURES}-{BRUTE_FORCE_FAILURES - 1} failures within "
                    f"{REPEATED_WINDOW}s; at {BRUTE_FORCE_FAILURES}+ it becomes brute force)."
                )
                out.append(self.finding(
                    events=burst, sev=sev,
                    threshold={"failures": REPEATED_FAILURES, "window_seconds": REPEATED_WINDOW,
                               "brute_force_failures": BRUTE_FORCE_FAILURES},
                    observed={"failures": len(burst)},
                    reasoning=reasoning, entity=f"{ip}|{user}", src_ip=ip, username=user,
                ))
        return out


class PasswordSprayingRule(Rule):
    id = "password_spraying"
    name = "Password spraying"
    category = "Credential Access"
    log_types = (LogType.AUTH,)
    mitre = ["T1110.003 Password Spraying"]

    def evaluate(self, events):
        fails = group_by(_failures(events), lambda e: e.src_ip)
        succ_by_ip = group_by(_successes(events), lambda e: e.src_ip)
        out: list[Finding] = []
        for ip, evs in fails.items():
            for burst in find_bursts(evs, SPRAY_WINDOW, SPRAY_USERS, metric="distinct", key=lambda e: e.username):
                users = sorted({e.username for e in burst if e.username})
                sev = SeverityBuilder(Severity.HIGH, f"One source failed against {len(users)} different accounts")
                targeted = set(users)
                hit = next((s for s in succ_by_ip.get(ip, [])
                            if s.username in targeted and burst[0].timestamp <= s.timestamp <= burst[-1].timestamp + timedelta(seconds=SPRAY_WINDOW)), None)
                evidence = list(burst)
                if hit:
                    sev.escalate(f"A login succeeded for targeted account '{hit.username}' from the same IP")
                    evidence.append(hit)
                reasoning = (
                    f"{ip} failed to authenticate as {len(users)} distinct accounts ({', '.join(users[:10])}) with "
                    f"{len(burst)} attempts between {fmt_ts(burst[0].timestamp)} and {fmt_ts(burst[-1].timestamp)} "
                    f"(rule: >= {SPRAY_USERS} distinct accounts within {SPRAY_WINDOW}s)."
                )
                out.append(self.finding(
                    events=evidence, sev=sev,
                    threshold={"distinct_users": SPRAY_USERS, "window_seconds": SPRAY_WINDOW},
                    observed={"distinct_users": len(users), "attempts": len(burst), "users": users[:20],
                              "followed_by_success": bool(hit)},
                    reasoning=reasoning, entity=f"{ip}", src_ip=ip, username=None,
                ))
        return out


class UnusualAuthRule(Rule):
    id = "unusual_auth"
    name = "Off-hours login from a new IP"
    category = "Suspicious Login"
    log_types = (LogType.AUTH,)
    mitre = ["T1078 Valid Accounts"]

    def evaluate(self, events):
        succ = _successes(events)
        fails = group_by(_failures(events), lambda e: (e.src_ip, e.username))
        baseline: dict[str, set[str]] = {}
        for s in succ:
            if s.username and s.src_ip and BUSINESS_START_HOUR <= s.timestamp.hour < BUSINESS_END_HOUR:
                baseline.setdefault(s.username, set()).add(s.src_ip)
        out: list[Finding] = []
        for s in succ:
            if not (s.username and s.src_ip):
                continue
            if BUSINESS_START_HOUR <= s.timestamp.hour < BUSINESS_END_HOUR:
                continue
            if s.src_ip in baseline.get(s.username, set()):
                continue
            if not baseline.get(s.username):
                continue  # no baseline for this user: cannot call an IP "new"
            recent_fails = [f for f in fails.get((s.src_ip, s.username), [])
                            if timedelta(0) <= s.timestamp - f.timestamp <= timedelta(seconds=SUCCESS_AFTER_WINDOW)]
            if len(recent_fails) >= 3:
                continue  # already explained by the credential-attack rules
            sev = SeverityBuilder(Severity.MEDIUM, "Successful login outside business hours from an IP not seen in the user's normal activity")
            if is_external_ip(s.src_ip):
                sev.escalate("Source IP is external to the organisation")
            reasoning = (
                f"'{s.username}' logged in from {s.src_ip} at {fmt_ts(s.timestamp)}, outside business hours "
                f"({BUSINESS_START_HOUR:02d}:00-{BUSINESS_END_HOUR:02d}:00 UTC). This IP does not appear among the user's "
                f"business-hours login IPs in this dataset ({', '.join(sorted(baseline[s.username]))})."
            )
            out.append(self.finding(
                events=[s], sev=sev,
                threshold={"business_hours_utc": [BUSINESS_START_HOUR, BUSINESS_END_HOUR], "requires_baseline_ip_mismatch": True},
                observed={"login_hour_utc": s.timestamp.hour, "baseline_ips": sorted(baseline[s.username])},
                reasoning=reasoning, entity=f"{s.src_ip}|{s.username}|{s.id}", src_ip=s.src_ip, username=s.username,
            ))
        return out
