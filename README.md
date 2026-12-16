# auth-triage

Multi-signal authentication log correlation and impossible-travel triage engine designed to reduce VPN, proxy, and NAT false positives.

## Features
- Haversine travel speed calculation between consecutive successful logins per user.
- Multi-signal risk scoring across ASN shifts, device changes, recent failure bursts (15m window), and scripted User-Agents.
- Explicit VPN ASN discount when device continuity holds and no recent failures precede login.

## Usage
1. python3 src/correlator.py data/sample_auth_logs.json
2. PYTHONPATH=. pytest -v
