# Auth Triage Edge Cases & Analyst Notes

- VPN & Carrier NAT: Shared egress IPs and VPN exit nodes frequently trigger raw geo-velocity alerts. Correlating device_id continuity and recent failures prevents unnecessary escalations.
- Unlisted Exit Nodes: A new VPN or cloud egress ASN not in known_vpn_asns can still score MEDIUM/HIGH if paired with an unknown device or scripted client.
- Session Replay / MFA Bypass: Attackers using valid session tokens or MFA fatigue may appear with normal browser User-Agents; pair auth triage with post-login privilege, token, or mailbox/API activity.
