"""Generate the bundled sample datasets deterministically.

Run from backend/:   python scripts/generate_sample_data.py

All attacker/external IPs come from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) so nothing here refers to real hosts.
Each file contains: benign baseline traffic, seeded attack scenarios with KNOWN properties,
and deliberate false-positive / just-below-threshold cases. The scenarios are recorded in
data/sample_logs/manifest.json and become the oracle for the detection tests (Phase 3).
"""
import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data" / "sample_logs"
D = datetime(2026, 3, 10, tzinfo=timezone.utc)  # all data is for this one (UTC) day


def at(h: int, m: int = 0, s: float = 0) -> datetime:
    return D + timedelta(hours=h, minutes=m, seconds=s)


def iso_z(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ auth.csv
def build_auth() -> tuple[list[dict], list[dict]]:
    rng = random.Random(1001)
    rows: list[dict] = []
    users = {"alice": "10.0.1.11", "bob": "10.0.1.12", "carol": "10.0.1.13", "dave": "10.0.1.14",
             "erin": "10.0.1.15", "frank": "10.0.1.16", "admin": "10.0.1.2"}

    def add(t, ip, user, host, outcome, msg):
        rows.append({"timestamp": iso_z(t), "src_ip": ip, "username": user, "host": host,
                     "event_type": "login", "outcome": outcome, "message": msg})

    # benign baseline: each user logs in 4 times during business hours from their usual IP
    for user, ip in users.items():
        for hh in (8, 11, 14, 16):
            add(at(hh, rng.randint(0, 50), rng.randint(0, 59)), ip, user,
                rng.choice(["vpn01", "web01", "dc01"]), "success", "Login successful")
    # FP-1: single typo then success (below every threshold)
    add(at(9, 14, 5), users["alice"], "alice", "vpn01", "failure", "Invalid password")
    add(at(9, 14, 40), users["alice"], "alice", "vpn01", "success", "Login successful")
    # FP-2: two typos then success
    for s in (10, 50):
        add(at(13, 2, s), users["carol"], "carol", "vpn01", "failure", "Invalid password")
    add(at(13, 3, 30), users["carol"], "carol", "vpn01", "success", "Login successful")

    # S1 brute force then compromise: 25 failures vs admin in ~3 min, then success
    for i in range(25):
        add(at(2, 14, i * 7), "203.0.113.50", "admin", "vpn01", "failure", "Invalid password")
    add(at(2, 18, 5), "203.0.113.50", "admin", "vpn01", "success", "Login successful")

    # S2 password spraying: 8 distinct users, one failure each, ~4 minutes (8 < brute-force threshold)
    for i, u in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "admin", "guest"]):
        add(at(11, 30, i * 30), "198.51.100.23", u, "vpn01", "failure", "Invalid password")

    # S3 repeated failures for one user from an internal IP: 6 failures in ~4 min, then success
    for i in range(6):
        add(at(14, 20, i * 45), users["bob"], "bob", "web01", "failure", "Invalid password")
    add(at(14, 25, 10), users["bob"], "bob", "web01", "success", "Login successful")

    # S4 just below the brute-force threshold: 9 failures in ~4 min against a service account
    for i in range(9):
        add(at(16, 0, i * 28), "192.0.2.44", "svc_backup", "dc01", "failure", "Invalid password")

    # S5 unusual authentication: carol succeeds at 03:12 from a never-seen external IP
    add(at(3, 12, 40), "192.0.2.99", "carol", "vpn01", "success", "Login successful")

    rows.sort(key=lambda r: r["timestamp"])
    scenarios = [
        {"id": "AUTH-BRUTE-01", "rule": "brute_force", "src_ip": "203.0.113.50", "username": "admin",
         "failures": 25, "followed_by_success": True, "expected_severity_hint": "Critical"},
        {"id": "AUTH-SPRAY-01", "rule": "password_spraying", "src_ip": "198.51.100.23",
         "distinct_users": 8, "failures": 8},
        {"id": "AUTH-REPEAT-01", "rule": "repeated_failed_login", "src_ip": "10.0.1.12",
         "username": "bob", "failures": 6},
        {"id": "AUTH-BOUNDARY-01", "rule": "repeated_failed_login", "src_ip": "192.0.2.44",
         "username": "svc_backup", "failures": 9,
         "note": "just below the brute-force threshold of 10; must NOT be classed as brute force"},
        {"id": "AUTH-UNUSUAL-01", "rule": "unusual_auth", "src_ip": "192.0.2.99", "username": "carol",
         "note": "off-hours success from a first-seen IP"},
        {"id": "AUTH-FP-01", "rule": "none", "username": "alice", "note": "1 failure then success: benign"},
        {"id": "AUTH-FP-02", "rule": "none", "username": "carol", "note": "2 failures then success: benign"},
    ]
    return rows, scenarios


# -------------------------------------------------------------- firewall.csv
def build_firewall() -> tuple[list[dict], list[dict]]:
    rng = random.Random(2002)
    rows: list[dict] = []

    def add(t, src, dst, dport, action, rule, proto="TCP"):
        rows.append({"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "src_ip": src, "dst_ip": dst,
                     "src_port": rng.randint(49152, 65535), "dst_port": dport, "protocol": proto,
                     "action": action, "rule": rule})

    # benign baseline outbound traffic
    for _ in range(90):
        add(at(rng.randint(8, 17), rng.randint(0, 59), rng.randint(0, 59)),
            f"10.0.1.{rng.randint(11, 16)}", rng.choice(["192.0.2.10", "198.51.100.10"]),
            rng.choice([443, 443, 443, 80, 53]), "allow", "ALLOW-OUT")

    # S1 port scan (vertical): 40 distinct ports in 20 s against one host
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306,
             3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017] + list(range(1000, 1014))
    for i, p in enumerate(ports):
        add(at(1, 30, i * 0.5), "203.0.113.77", "10.0.2.10", p,
            "allow" if p in (22, 80, 443) else "deny", "DENY-IN-DEFAULT")

    # S2 horizontal sweep: SMB on 12 internal hosts in 30 s (few ports, many hosts)
    for i in range(12):
        add(at(4, 10, i * 2.5), "203.0.113.88", f"10.0.2.{11 + i}", 445, "deny", "DENY-IN-DEFAULT")

    # FP-1 benign high volume: one source, one port, 120 connections over 10 minutes
    for i in range(120):
        add(at(12, 0, i * 5), "10.0.1.5", "10.0.2.20", 443, "allow", "ALLOW-INTERNAL")

    # FP-2 just below the port-scan threshold: 14 distinct ports in 60 s (internal monitoring)
    for i in range(14):
        add(at(15, 0, i * 4), "10.0.1.6", "10.0.2.30", 8000 + i, "allow", "ALLOW-INTERNAL")

    # S3 repeated denies to one port, never allowed: suspicious IP (30 denies over 10 minutes)
    for i in range(30):
        add(at(20, 0, i * 20), "198.51.100.200", "10.0.2.10", 3389, "deny", "DENY-IN-DEFAULT")

    rows.sort(key=lambda r: r["timestamp"])
    scenarios = [
        {"id": "FW-SCAN-01", "rule": "port_scan", "src_ip": "203.0.113.77", "distinct_ports": 40,
         "window_seconds": 20},
        {"id": "FW-SWEEP-01", "rule": "port_scan", "src_ip": "203.0.113.88", "distinct_hosts": 12,
         "window_seconds": 30},
        {"id": "FW-SUSIP-01", "rule": "suspicious_ip", "src_ip": "198.51.100.200", "denies": 30,
         "allows": 0, "distinct_ports": 1},
        {"id": "FW-FP-01", "rule": "none", "src_ip": "10.0.1.5",
         "note": "120 connections to a single port: benign, not a scan"},
        {"id": "FW-FP-02", "rule": "none", "src_ip": "10.0.1.6", "distinct_ports": 14,
         "note": "14 ports in 60 s: just below the 15-port threshold"},
    ]
    return rows, scenarios


# --------------------------------------------------------------- network.json
def build_network() -> tuple[list[dict], list[dict]]:
    rng = random.Random(3003)
    rows: list[dict] = []

    def add(t, src, dst, dport, sent, recv, proto="TCP"):
        rows.append({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S+00:00"), "src_ip": src, "dst_ip": dst,
                     "src_port": rng.randint(49152, 65535), "dst_port": dport, "protocol": proto,
                     "bytes_sent": sent, "bytes_received": recv, "duration_ms": rng.randint(20, 9000)})

    for _ in range(120):
        add(at(rng.randint(8, 17), rng.randint(0, 59), rng.randint(0, 59)),
            f"10.0.1.{rng.randint(11, 16)}", rng.choice(["192.0.2.10", "198.51.100.10"]), 443,
            rng.randint(1_000, 60_000), rng.randint(20_000, 2_000_000))
    for _ in range(10):  # the later-exfiltrating host behaves normally during the day
        add(at(rng.randint(8, 17), rng.randint(0, 59), rng.randint(0, 59)), "10.0.1.34",
            "192.0.2.10", 443, rng.randint(5_000, 40_000), rng.randint(50_000, 900_000))

    # S1 data exfiltration: three huge uploads to one external IP at night
    for (h, m), sent in (((3, 40), 640_000_000), ((3, 41), 710_000_000), ((3, 43), 585_000_000)):
        add(at(h, m, rng.randint(0, 59)), "10.0.1.34", "203.0.113.9", 443, sent, rng.randint(2_000, 9_000))

    # FP-1 benign nightly internal backup (internal -> internal, large)
    for h, m in ((1, 0), (1, 30)):
        add(at(h, m), "10.0.3.5", "10.0.3.6", 445, 100_000_000, 4_000)

    rows.sort(key=lambda r: r["timestamp"])
    scenarios = [
        {"id": "NET-EXFIL-01", "rule": "unusual_traffic", "src_ip": "10.0.1.34", "dst_ip": "203.0.113.9",
         "flows": 3, "total_bytes_sent": 1_935_000_000},
        {"id": "NET-FP-01", "rule": "none", "src_ip": "10.0.3.5",
         "note": "large internal-to-internal nightly backup: benign"},
    ]
    return rows, scenarios


# ---------------------------------------------------------------- system.json
def build_system() -> tuple[list[dict], list[dict]]:
    rng = random.Random(4004)
    rows: list[dict] = []

    def add(t, host, event_id, etype, user, msg):
        rows.append({"timestamp": int(t.timestamp()), "host": host, "event_id": event_id,
                     "event_type": etype, "username": user, "message": msg})

    for _ in range(40):
        kind = rng.choice([(7036, "service_state_change", "SYSTEM", "Service entered the running state"),
                           (1000, "cron_job", "root", "Scheduled job completed"),
                           (1001, "package_update", "root", "Package index refreshed")])
        add(at(rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59)),
            rng.choice(["web01", "db01", "dc01"]), *kind)

    # S1 privilege escalation chain at 03:05 on web01 / dc01
    add(at(3, 5, 11), "web01", 4670, "sudo", "dave", "dave : TTY=pts/0 ; USER=root ; COMMAND=/bin/bash")
    add(at(3, 6, 2), "dc01", 4720, "account_created", "dave", "User account 'mallory' created by dave")
    add(at(3, 6, 40), "dc01", 4732, "group_member_added", "dave",
        "Member 'mallory' added to group 'Administrators' by dave")

    # FP-1 routine special-privileges assignment for the SYSTEM account (benign)
    for h in (8, 12, 16):
        add(at(h, 0, 3), "dc01", 4672, "special_privileges_assigned", "SYSTEM",
            "Special privileges assigned to new logon: SYSTEM")
    # FP-2 admin runs routine maintenance with sudo during business hours
    add(at(10, 15, 20), "web01", 4670, "sudo", "admin",
        "admin : TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/apt update")

    rows.sort(key=lambda r: r["timestamp"])
    scenarios = [
        {"id": "SYS-PRIVESC-01", "rule": "privilege_escalation", "username": "dave",
         "events": ["sudo to root", "account created", "added to Administrators"]},
        {"id": "SYS-FP-01", "rule": "none", "username": "SYSTEM",
         "note": "event 4672 for SYSTEM is routine and benign"},
        {"id": "SYS-FP-02", "rule": "none", "username": "admin",
         "note": "admin sudo during business hours: low-risk at most"},
    ]
    return rows, scenarios


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = {"description": "Bundled sample datasets (synthetic; RFC 5737 documentation IPs only).",
                "reference_date": "2026-03-10", "datasets": []}

    rows, sc = build_auth()
    with open(OUT / "auth.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    manifest["datasets"].append({"file": "auth.csv", "name": "Demo - Authentication logs",
                                 "log_type": "auth", "events": len(rows), "scenarios": sc})

    rows, sc = build_firewall()
    with open(OUT / "firewall.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    manifest["datasets"].append({"file": "firewall.csv", "name": "Demo - Firewall logs",
                                 "log_type": "firewall", "events": len(rows), "scenarios": sc})

    rows, sc = build_network()
    (OUT / "network.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    manifest["datasets"].append({"file": "network.json", "name": "Demo - Network traffic logs",
                                 "log_type": "network", "events": len(rows), "scenarios": sc})

    rows, sc = build_system()
    (OUT / "system.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    manifest["datasets"].append({"file": "system.json", "name": "Demo - System event logs",
                                 "log_type": "system", "events": len(rows), "scenarios": sc})

    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    for d in manifest["datasets"]:
        print(f"{d['file']:14s} {d['events']:4d} events, {len(d['scenarios'])} scenarios")


if __name__ == "__main__":
    main()
