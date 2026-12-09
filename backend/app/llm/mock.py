"""Deterministic offline analysis. Output is always labelled MOCK mode by the caller."""
from __future__ import annotations

from app.llm.schemas import IncidentAnalysis

_RULES = {
    "brute_force": dict(
        what="Many failed logins hit one account from a single source in a short time, which is the pattern of automated password guessing.",
        assess="Consistent with a brute-force attack (T1110). If a successful login followed, the account should be treated as compromised.",
        fp=["A user or service retrying with an expired password can produce bursts, but not usually at this rate or from an external IP."],
        actions=["Block the source IP at the VPN/firewall.", "Reset the targeted account's password and revoke its active sessions.",
                 "Review everything the account did after the successful login.", "Enforce MFA and account lockout on the affected service."]),
    "success_after_failures": dict(
        what="A login succeeded shortly after a run of failures for the same account and IP.",
        assess="Suggests the correct password may have been found by guessing, or that a user finally typed it correctly. Source and failure volume decide which.",
        fp=["Users mistyping a password a few times before succeeding is common, particularly from internal addresses."],
        actions=["Confirm with the account owner whether they made these attempts.", "If they did not, reset credentials and revoke sessions.",
                 "Check post-login activity for unusual access."]),
    "repeated_failed_login": dict(
        what="A moderate number of failed logins occurred for one account from one source.",
        assess="Below the brute-force threshold; most often a forgotten or stale password but worth validating.",
        fp=["Forgotten passwords and misconfigured service accounts with stale credentials."],
        actions=["Contact the user or service owner to confirm.", "Fix stale service credentials if that is the cause.",
                 "Watch for a rise in failures or a later success from the same source."]),
    "password_spraying": dict(
        what="One source failed to authenticate against many different accounts, typically one attempt each.",
        assess="Consistent with password spraying (T1110.003), designed to stay under per-account lockout limits.",
        fp=["A misconfigured client or shared NAT address cycling through user names."],
        actions=["Block the source IP.", "Check whether any targeted account later logged in successfully from it.",
                 "Require MFA and ban common passwords."]),
    "unusual_auth": dict(
        what="A successful login happened outside business hours from an IP not seen in the user's normal activity.",
        assess="Could indicate use of a stolen valid account (T1078), but could also be legitimate travel or remote work.",
        fp=["The user working remotely or travelling; a new device or network."],
        actions=["Ask the user whether they logged in at that time from that location.", "If not, reset credentials and revoke sessions.",
                 "Review what was accessed during the session."]),
    "port_scan": dict(
        what="One source probed many ports or many hosts within a minute.",
        assess="Reconnaissance (T1046/T1595). Allowed probes reveal which services are reachable.",
        fp=["An authorised vulnerability scanner or monitoring tool."],
        actions=["Block the scanning IP.", "Review which probes were allowed and close unnecessary exposure.",
                 "Monitor for follow-up authentication or exploit attempts from the same source."]),
    "suspicious_ip": dict(
        what="An external address was repeatedly blocked by the firewall on the same service.",
        assess="Likely automated attack tooling targeting an exposed service (T1190); the firewall stopped every attempt.",
        fp=["A misconfigured external client retrying a closed service."],
        actions=["Add the address to a block list.", "Remove direct internet exposure of administrative ports such as RDP.",
                 "Keep monitoring for a change of tactic."]),
    "unusual_traffic": dict(
        what="An internal host sent a very large volume of data to an external address.",
        assess="Possible data exfiltration (T1041/T1048). Needs urgent validation of what the host is and whether the transfer was approved.",
        fp=["Approved cloud backup or sync jobs; internal-to-internal transfers are excluded by this rule."],
        actions=["Identify the host and owner and confirm whether the transfer was authorised.", "Isolate the host and block the destination if not.",
                 "Preserve logs and disk/memory evidence.", "Assess which data could have left and involve privacy/legal teams if sensitive."]),
    "privilege_escalation": dict(
        what="One user escalated to root, created an account and/or added a member to a privileged group within a short period.",
        assess="Matches privilege escalation and persistence (T1548, T1136, T1098); the combination is rarely routine.",
        fp=["An administrator performing approved changes; check against change records."],
        actions=["Verify the changes against change tickets.", "Disable the new account and remove it from privileged groups if unapproved.",
                 "Reset the acting user's credentials and audit all privileged memberships."]),
}


def mock_analysis(ctx: dict, sources: list[dict]) -> IncidentAnalysis:
    dets = ctx["detections"]
    rule_ids = list(dict.fromkeys(d["rule_id"] for d in dets))
    what, assess, fps, actions, mitre = [], [], [], [], []
    for rid in rule_ids:
        t = _RULES.get(rid)
        if t:
            what.append(t["what"]); assess.append(t["assess"]); fps += t["fp"]; actions += t["actions"]
    for d in dets:
        mitre += d["mitre"]
    evidence = [f"{d['rule_name']} ({d['severity']}): {d['reasoning']}" for d in dets][:12]
    sev = ctx["severity"]
    conf = "High" if sev in ("High", "Critical") and any(d["observed"].get("followed_by_success") or d["event_count"] >= 20 for d in dets) \
        else ("Medium" if sev in ("High", "Critical", "Medium") else "Low")
    where = f"from {ctx['source_ip']}" if ctx["source_ip"] else (f"by user {dets[0]['username']}" if dets and dets[0]["username"] else "")
    src_names = ", ".join(sorted({s["title"].split(" (")[0] for s in sources[:3]}))
    summary = f"{ctx['category']} incident {ctx['incident_id']} {where} rated {sev}: {len(dets)} deterministic detection(s) fired."
    actions = list(dict.fromkeys(actions))
    if src_names:
        actions.append(f"Cross-check the playbooks retrieved from the knowledge base ({src_names}).")
    return IncidentAnalysis(
        summary=summary[:800],
        what_happened=" ".join(what)[:2500] or ctx["description"][:2500],
        attack_assessment=(" ".join(assess) + " [Offline MOCK analysis generated from the detection evidence, not by an AI model.]")[:1500],
        confidence=conf, key_evidence=evidence, mitre_techniques=list(dict.fromkeys(mitre))[:10],
        false_positive_considerations=list(dict.fromkeys(fps))[:8], recommended_actions=actions[:12],
    )


def mock_chat(question: str, ctx: dict, analysis: dict | None) -> str:
    q = question.lower()
    dets = ctx["detections"]
    if any(w in q for w in ("severity", "why critical", "why high", "why medium", "rated")):
        lines = [f"The incident is {ctx['severity']} because its highest-severity detection is {ctx['severity']}. Severity steps:"]
        for d in dets:
            steps = "; ".join(f"{s['severity']} - {s['reason']}" for s in d["severity_calculation"])
            lines.append(f"- {d['rule_name']}: {steps}")
        return "\n".join(lines)
    if any(w in q for w in ("false positive", "benign", "legit", "innocent")):
        fps = (analysis or {}).get("false_positive_considerations") or ["No specific benign explanation is recorded; verify with the account or host owner."]
        return "Possible benign explanations:\n" + "\n".join(f"- {x}" for x in fps)
    if any(w in q for w in ("do next", "respond", "contain", "mitigat", "remediat", "recommend", "next step", "steps")):
        acts = (analysis or {}).get("recommended_actions") or ["Run the analysis first to get tailored response steps."]
        return "Recommended response:\n" + "\n".join(f"{i}. {a}" for i, a in enumerate(acts, 1))
    if any(w in q for w in ("evidence", "proof", "which events", "logs")):
        return "Evidence:\n" + "\n".join(f"- {d['rule_name']}: {d['reasoning']} (event IDs sample: {[e['id'] for e in d['evidence_events_sample']][:8]})" for d in dets)
    if any(w in q for w in ("mitre", "technique", "tactic", "att&ck")):
        techs = sorted({m for d in dets for m in d["mitre"]})
        return "Mapped MITRE ATT&CK hints: " + (", ".join(techs) or "none")
    if any(w in q for w in ("who", "which ip", "source", "attacker", "user")):
        return f"Source IP: {ctx['source_ip'] or 'n/a'}; users involved: {', '.join(sorted({d['username'] for d in dets if d['username']})) or 'n/a'}."
    base = (analysis or {}).get("summary") or ctx["description"]
    return f"{base}\n\nAsk about: why this severity, evidence, false positives, MITRE techniques or what to do next. (Offline MOCK assistant.)"
