# Network Service Discovery and Port Scanning (MITRE ATT&CK T1046, T1595)

## Overview
Port scanning probes many ports on one host (vertical scan) or one port across many hosts (horizontal sweep) to find exposed services. It is usually reconnaissance before exploitation.

## Indicators
- One source touching 15 or more distinct ports within a minute.
- One source connecting to 10 or more distinct hosts within a minute.
- Mostly denied connections, with a few allowed ones that reveal open services.
- Sequential or well-known ports such as 21, 22, 23, 25, 80, 443, 3389.

## Investigation steps
1. Identify which probes were allowed: those ports are reachable from the outside.
2. Check whether the allowed services are patched and meant to be exposed.
3. Watch for follow-up authentication attempts or exploit traffic from the same source.

## Response and containment
- Block the scanning IP, and rate-limit connection attempts per source.
- Close or restrict any allowed service that does not need internet exposure.
- Add the source to a watchlist and monitor for follow-on activity.
