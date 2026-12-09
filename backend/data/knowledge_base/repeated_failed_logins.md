# Repeated Failed Logins and Suspicious Successes (T1110, T1078)

## Overview
A handful of failed logins is usually a user mistyping a password. A moderate number of failures from one source, or a successful login at an unusual time from an IP not seen before, deserves a quick check because it can be an early stage of a credential attack or use of stolen valid accounts.

## Indicators
- Five to nine failed logins for one account within ten minutes.
- A successful login right after a run of failures.
- An off-hours login from an IP that does not appear in the user's normal activity.

## Investigation steps
1. Contact the user: did they mistype a password, return from travel, or use a new network?
2. Compare the source IP with the user's usual locations and devices.
3. Review activity after the successful login for anything the user would not normally do.

## Response and containment
- If the user cannot explain it, reset the password and revoke sessions.
- If it is a forgotten password or a misconfigured service account, close as a false positive and fix the service credentials.
- Consider conditional access rules that challenge logins from new locations at unusual hours.
