# Data Exfiltration Over Network (MITRE ATT&CK T1041, T1048)

## Overview
Exfiltration is the movement of stolen data out of the network, often over HTTPS to an attacker-controlled server. A large volume sent from an internal host to an unfamiliar external address, particularly at night, is a key indicator.

## Indicators
- Hundreds of megabytes or more sent from one internal host to one external IP.
- Transfers outside business hours or with little inbound traffic in return.
- Encrypted channels such as TCP 443 to an address never seen before.
- Often follows credential compromise or privilege escalation on the source host.

## Investigation steps
1. Identify the internal host and its owner; determine if the transfer was authorised (backup, cloud sync).
2. Check the destination's reputation, ownership and whether it was contacted before.
3. Review earlier activity on the host: new accounts, tools, staging of archives.
4. Estimate what data may have left and its sensitivity.

## Response and containment
- Isolate the host and block the destination address.
- Preserve evidence: memory, disk image and network logs.
- Engage incident response and legal/privacy teams if sensitive data is involved.
- Rotate credentials that were present on the host.
