# General Incident Response Guidance (NIST SP 800-61 style)

## Overview
Effective response follows preparation, detection and analysis, containment, eradication, recovery and lessons learned. Analysts should work from evidence, document every action and keep the incident status current.

## Investigation steps
1. Validate the detection against the underlying log events before acting.
2. Establish scope: affected accounts, hosts, time range and data.
3. Correlate with other log sources for the same IP, user or host.
4. Decide on severity using impact and confidence, and note false-positive possibilities.

## Response and containment
- Contain first with the least disruptive measure that stops the activity (block IP, disable account).
- Preserve evidence before wiping or rebuilding systems.
- Record notes and status changes so the timeline can be reconstructed.
- After resolution, tune rules and fix the root cause such as weak passwords or exposed services.
