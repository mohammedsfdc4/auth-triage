#!/usr/bin/env python3
import argparse
import json
import math
from datetime import datetime
from pathlib import Path
import yaml

SCRIPTED_UAS = ("python-requests", "curl/", "go-http-client", "wget/", "powershell")


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def correlate_events(events: list[dict], rules: dict) -> list[dict]:
    weights = rules["weights"]
    max_kmh = float(rules["max_plausible_kmh"])
    vpn_asns = rules.get("known_vpn_asns", {})
    thresholds = rules["severity_thresholds"]

    by_user: dict[str, list[dict]] = {}
    for ev in events:
        by_user.setdefault(ev["user"], []).append(ev)

    findings = []
    for user, u_events in by_user.items():
        u_events.sort(key=lambda x: parse_ts(x["ts"]))
        last_success = None
        recent_failures: list[datetime] = []

        for ev in u_events:
            now = parse_ts(ev["ts"])
            if ev["status"] != "success":
                recent_failures.append(now)
                continue

            # Count failures within 15 minutes before this success
            recent_failures = [t for t in recent_failures if 0 <= (now - t).total_seconds() <= 900]
            fail_count = len(recent_failures)

            if last_success is None:
                last_success = ev
                continue

            prev_ts = parse_ts(last_success["ts"])
            hours = max((now - prev_ts).total_seconds() / 3600.0, 1e-4)
            dist_km = haversine_km(last_success["lat"], last_success["lon"], ev["lat"], ev["lon"])
            speed_kmh = dist_km / hours

            score = 0
            signals = []

            if dist_km > 100 and speed_kmh > max_kmh:
                score += weights["impossible_travel"]
                signals.append(f"Impossible travel: {dist_km:.0f} km in {hours*60:.1f} min ({speed_kmh:.0f} km/h)")

            same_device = ev["device_id"] == last_success["device_id"]
            if not same_device:
                score += weights["new_device"]
                signals.append(f"Device changed ({last_success['device_id']} -> {ev['device_id']})")

            if ev["asn"] != last_success["asn"]:
                score += weights["new_asn"]
                signals.append(f"ASN changed ({last_success['asn']} -> {ev['asn']})")

            if fail_count >= 3:
                score += weights["preceding_failures"]
                signals.append(f"{fail_count} failed logins in prior 15m")

            ua_lower = ev.get("user_agent", "").lower()
            if any(sig in ua_lower for sig in SCRIPTED_UAS):
                score += weights["automation_ua"]
                signals.append(f"Scripted User-Agent ({ev['user_agent']})")

            # Human-analyst suppression: known VPN ASN + same trusted device
            if ev["asn"] in vpn_asns and same_device and fail_count == 0:
                score = max(0, score - int(rules.get("vpn_travel_discount", 30)))
                signals.append(f"Discounted: known VPN ASN ({vpn_asns[ev['asn']]}) on same trusted device")

            severity = "HIGH" if score >= thresholds["high"] else ("MEDIUM" if score >= thresholds["medium"] else "LOW")
            findings.append({
                "user": user,
                "ts": ev["ts"],
                "src_ip": ev["ip"],
                "country": ev["country"],
                "asn": ev["asn"],
                "risk_score": score,
                "severity": severity,
                "signals": signals,
            })
            last_success = ev

    return findings


def main() -> None:
    parser = argparse.ArgumentParser(description="Correlate auth logs for multi-signal impossible travel.")
    parser.add_argument("logs", type=Path, help="Path to auth logs JSON")
    parser.add_argument("--rules", type=Path, default=Path("config/triage_rules.yaml"))
    args = parser.parse_args()

    events = json.loads(args.logs.read_text(encoding="utf-8"))
    rules = yaml.safe_load(args.rules.read_text(encoding="utf-8"))
    results = correlate_events(events, rules)

    for r in results:
        print(f"[{r['severity']}] user={r['user']} score={r['risk_score']} ip={r['src_ip']} ({r['country']}/{r['asn']})")
        for s in r["signals"]:
            print(f"   - {s}")


if __name__ == "__main__":
    main()
