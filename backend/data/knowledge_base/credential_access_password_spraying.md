# Password Spraying (MITRE ATT&CK T1110.003)

## Overview
Password spraying tries one or a few common passwords against many different accounts to stay below per-account lockout thresholds. From a log point of view it looks like one source with a single failure for many different usernames.

## Indicators
- One IP failing authentication against five or more distinct usernames in a short period.
- Roughly one failure per account, which keeps per-account counts low.
- A success for one of the targeted accounts from the same IP.

## Investigation steps
1. List every account targeted and check whether any later succeeded from the same IP.
2. Review the targeted accounts for weak or reused passwords.
3. Search for the source IP across VPN, mail and web authentication logs.

## Response and containment
- Block the source IP and notify owners of any account that succeeded.
- Reset passwords of targeted accounts that show a success, and require MFA.
- Ban common passwords and monitor for distributed spraying from many IPs.
