# Privilege Escalation and Account Manipulation (MITRE ATT&CK T1548, T1136, T1098)

## Overview
After gaining a foothold, attackers raise privileges and create persistence by running commands as root, creating new accounts and adding them to administrative groups. Any single step can be routine; the combination in a short period is suspicious.

## Indicators
- A shell obtained through sudo to root, followed by creation of a new user account.
- A new account added to Administrators, Domain Admins, wheel or sudo group.
- Actions performed by an account that does not normally administer systems.
- Events on a domain controller soon after activity on a member server.

## Investigation steps
1. Verify with the user and change records whether the account creation and group change were approved.
2. Identify the new account, who created it, and any logins that used it.
3. Review the commands run during the privileged session.
4. Check how the acting user's account was accessed (earlier brute force or suspicious login).

## Response and containment
- Disable the new account and remove it from privileged groups.
- Reset the acting user's credentials and revoke sessions.
- Audit all privileged group memberships and look for other persistence mechanisms.
- Investigate lateral movement from the affected hosts.
