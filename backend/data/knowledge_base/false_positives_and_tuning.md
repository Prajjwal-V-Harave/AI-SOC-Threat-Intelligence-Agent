# False Positives and Rule Tuning

## Overview
Not every detection is an attack. Knowing common benign causes avoids wasted effort and alert fatigue.

## Common benign causes
- A user mistyping a password once or twice before succeeding.
- Service accounts with an expired password retrying automatically.
- Authorised vulnerability scanners and monitoring tools generating scan-like traffic.
- Scheduled backups or cloud synchronisation sending large volumes of data; internal-to-internal transfers are normally not exfiltration.
- Routine system events such as privilege assignment for the SYSTEM account.
- Administrators using sudo during business hours as part of normal duties.

## Response and containment
- Confirm with the owner of the account, host or tool before escalating.
- If benign, mark the incident as False Positive with a note explaining why so the decision is auditable.
- Add allow-lists for known scanners and backup hosts rather than disabling the rule.
