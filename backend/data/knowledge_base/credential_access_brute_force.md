# Brute Force and Credential Stuffing (MITRE ATT&CK T1110)

## Overview
Brute force is the repeated guessing of passwords for a single account. Attackers automate attempts against VPN gateways, SSH, RDP and web logins. A burst of failed authentications from one source against one account, especially followed by a success, strongly suggests the password was guessed.

## Indicators
- Ten or more failed logins for one account from one IP within minutes.
- A successful login from the same IP shortly after the failures (likely compromise).
- Attempts against high-value accounts such as admin, root or service accounts.
- Activity outside business hours from an external address.

## Investigation steps
1. Confirm the failure burst and whether a success followed; note the exact timestamps.
2. Check what the account did after the successful login: new sessions, privilege use, data access.
3. Look for the same source IP against other accounts or hosts in other log sources.
4. Check whether the source IP is a known VPN, scanner or partner address.

## Response and containment
- Block the source IP at the firewall or VPN gateway.
- Force a password reset and revoke active sessions for the targeted account if a success followed.
- Enforce multi-factor authentication and account lockout after repeated failures.
- Review the account's activity from the success onward for lateral movement.
