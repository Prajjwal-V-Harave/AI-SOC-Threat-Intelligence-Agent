# Persistent Blocked Connection Attempts (MITRE ATT&CK T1190)

## Overview
A single external address repeatedly blocked by the firewall on the same service, for example RDP on port 3389, usually indicates automated attack tooling or an exploit attempt against a service that should not be reachable.

## Indicators
- Dozens of denied connections from one external IP in minutes.
- Only one or two destination ports, no allowed connections.
- Targets of commonly attacked services: RDP, SSH, SMB, databases.

## Investigation steps
1. Confirm the firewall really blocked every attempt and none got through.
2. Check threat intelligence feeds for the source address.
3. Verify that the targeted service is not unintentionally exposed anywhere else.

## Response and containment
- Add the address to a block list.
- Remove direct internet exposure of administrative services; require a VPN.
- Keep monitoring: persistence often precedes a change of tactic.
