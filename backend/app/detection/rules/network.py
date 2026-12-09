"""Firewall and network-flow rules."""
from __future__ import annotations

from app.core.enums import LogType, Outcome, Severity
from app.detection.base import Rule, SeverityBuilder, find_bursts, fmt_ts, group_by, is_external_ip, is_internal_ip

SCAN_WINDOW = 60
SCAN_PORTS = 15
SCAN_HOSTS = 10
SUSPICIOUS_IP_DENIES = 25
SUSPICIOUS_IP_WINDOW = 600
SUSPICIOUS_IP_MAX_PORTS = 3
EXFIL_BYTES = 500_000_000
EXFIL_CRITICAL_BYTES = 1_000_000_000
EXFIL_WINDOW = 3600


def _mb(n: float) -> str:
    return f"{n / 1_000_000:,.0f} MB"


class PortScanRule(Rule):
    id = "port_scan"
    name = "Port scan / host sweep"
    category = "Reconnaissance"
    log_types = (LogType.FIREWALL,)
    mitre = ["T1046 Network Service Discovery", "T1595 Active Scanning"]

    def evaluate(self, events):
        fw = [e for e in events if e.log_type == LogType.FIREWALL and e.src_ip]
        by_ip = group_by(fw, lambda e: e.src_ip)
        out = []
        for ip, evs in by_ip.items():
            for kind, key, thr, label in (
                ("vertical", lambda e: e.dst_port, SCAN_PORTS, "distinct destination ports"),
                ("horizontal", lambda e: e.dst_ip, SCAN_HOSTS, "distinct destination hosts"),
            ):
                usable = [e for e in evs if key(e) is not None]
                for burst in find_bursts(usable, SCAN_WINDOW, thr, metric="distinct", key=key):
                    n = len({key(e) for e in burst})
                    sev = SeverityBuilder(Severity.MEDIUM, f"One source touched {n} {label} within {SCAN_WINDOW}s")
                    if is_external_ip(ip):
                        sev.escalate("Source IP is external to the organisation")
                    allowed = sum(1 for e in burst if e.outcome == Outcome.ALLOW)
                    reasoning = (
                        f"{ip} contacted {n} {label} with {len(burst)} connections between {fmt_ts(burst[0].timestamp)} "
                        f"and {fmt_ts(burst[-1].timestamp)} ({'port scan' if kind == 'vertical' else 'host sweep'}; "
                        f"rule: >= {thr} {label} within {SCAN_WINDOW}s). {allowed} connection(s) were allowed by the firewall."
                    )
                    out.append(self.finding(
                        events=burst, sev=sev,
                        threshold={label.replace(" ", "_"): thr, "window_seconds": SCAN_WINDOW},
                        observed={"scan_type": kind, "distinct": n, "connections": len(burst), "allowed": allowed,
                                  "denied": sum(1 for e in burst if e.outcome == Outcome.DENY)},
                        reasoning=reasoning, entity=f"{ip}|{kind}", src_ip=ip, username=None,
                    ))
        return out


class SuspiciousIPRule(Rule):
    id = "suspicious_ip"
    name = "Persistent blocked connection attempts"
    category = "Suspicious Network Activity"
    log_types = (LogType.FIREWALL,)
    mitre = ["T1190 Exploit Public-Facing Application"]

    def evaluate(self, events):
        denies = [e for e in events if e.log_type == LogType.FIREWALL and e.src_ip and e.outcome == Outcome.DENY
                  and is_external_ip(e.src_ip)]
        allows_by_ip = group_by([e for e in events if e.log_type == LogType.FIREWALL and e.outcome == Outcome.ALLOW],
                                lambda e: e.src_ip)
        out = []
        for ip, evs in group_by(denies, lambda e: e.src_ip).items():
            for burst in find_bursts(evs, SUSPICIOUS_IP_WINDOW, SUSPICIOUS_IP_DENIES):
                ports = {e.dst_port for e in burst if e.dst_port is not None}
                if len(ports) > SUSPICIOUS_IP_MAX_PORTS:
                    continue  # many ports => the port-scan rule describes it better
                allowed = [a for a in allows_by_ip.get(ip, []) if burst[0].timestamp <= a.timestamp <= burst[-1].timestamp]
                if allowed:
                    continue
                sev = SeverityBuilder(Severity.MEDIUM, f"{len(burst)} blocked connections from one external source, no successful connections")
                if len(burst) >= 4 * SUSPICIOUS_IP_DENIES:
                    sev.escalate(f"Volume ({len(burst)}) is 4x the threshold")
                reasoning = (
                    f"External IP {ip} was denied {len(burst)} times, focused on port(s) {', '.join(map(str, sorted(ports)))}, "
                    f"between {fmt_ts(burst[0].timestamp)} and {fmt_ts(burst[-1].timestamp)}, with zero allowed connections "
                    f"(rule: >= {SUSPICIOUS_IP_DENIES} denies within {SUSPICIOUS_IP_WINDOW}s on <= {SUSPICIOUS_IP_MAX_PORTS} ports)."
                )
                out.append(self.finding(
                    events=burst, sev=sev,
                    threshold={"denies": SUSPICIOUS_IP_DENIES, "window_seconds": SUSPICIOUS_IP_WINDOW,
                               "max_distinct_ports": SUSPICIOUS_IP_MAX_PORTS},
                    observed={"denies": len(burst), "allows": 0, "distinct_ports": len(ports), "ports": sorted(ports)},
                    reasoning=reasoning, entity=f"{ip}", src_ip=ip, username=None,
                ))
        return out


class UnusualTrafficRule(Rule):
    id = "unusual_traffic"
    name = "Large outbound data transfer"
    category = "Data Exfiltration"
    log_types = (LogType.NETWORK,)
    mitre = ["T1041 Exfiltration Over C2 Channel", "T1048 Exfiltration Over Alternative Protocol"]

    def evaluate(self, events):
        flows = [e for e in events if e.log_type == LogType.NETWORK and e.src_ip and e.dst_ip and e.bytes_sent
                 and is_internal_ip(e.src_ip) and is_external_ip(e.dst_ip)]
        out = []
        for (src, dst), evs in group_by(flows, lambda e: (e.src_ip, e.dst_ip)).items():
            for burst in find_bursts(evs, EXFIL_WINDOW, EXFIL_BYTES, metric="sum", weight=lambda e: e.bytes_sent):
                total = sum(e.bytes_sent or 0 for e in burst)
                sev = SeverityBuilder(Severity.HIGH, f"{_mb(total)} sent from an internal host to an external address within {EXFIL_WINDOW // 60} minutes")
                if total >= EXFIL_CRITICAL_BYTES:
                    sev.escalate(f"Volume exceeds {_mb(EXFIL_CRITICAL_BYTES)}")
                reasoning = (
                    f"Internal host {src} sent {_mb(total)} to external {dst} in {len(burst)} flow(s) between "
                    f"{fmt_ts(burst[0].timestamp)} and {fmt_ts(burst[-1].timestamp)} "
                    f"(rule: >= {_mb(EXFIL_BYTES)} internal-to-external within {EXFIL_WINDOW}s). Internal-to-internal transfers are ignored."
                )
                out.append(self.finding(
                    events=burst, sev=sev,
                    threshold={"bytes_sent": EXFIL_BYTES, "window_seconds": EXFIL_WINDOW, "critical_bytes": EXFIL_CRITICAL_BYTES},
                    observed={"total_bytes_sent": total, "flows": len(burst), "dst_ip": dst,
                              "dst_ports": sorted({e.dst_port for e in burst if e.dst_port})},
                    reasoning=reasoning, entity=f"{src}|{dst}", src_ip=src, username=None,
                ))
        return out
