from src.correlator import correlate_events, haversine_km


def sample_rules():
    return {
        "max_plausible_kmh": 850.0,
        "known_vpn_asns": {"AS13335": "Cloudflare VPN"},
        "weights": {
            "impossible_travel": 35,
            "new_asn": 20,
            "new_device": 25,
            "preceding_failures": 20,
            "automation_ua": 15,
        },
        "vpn_travel_discount": 30,
        "severity_thresholds": {"high": 65, "medium": 35},
    }


def test_haversine_sf_to_la():
    dist = haversine_km(37.7749, -122.4194, 34.0522, -118.2437)
    assert 540 < dist < 570


def test_vpn_same_device_stays_low():
    events = [
        {"ts": "2026-12-16T08:00:00Z", "user": "u1", "ip": "104.28.1.1", "asn": "AS13335", "country": "US", "lat": 37.38, "lon": -122.08, "device_id": "d1", "user_agent": "Mozilla/5.0", "status": "success"},
        {"ts": "2026-12-16T08:05:00Z", "user": "u1", "ip": "104.28.2.2", "asn": "AS13335", "country": "US", "lat": 34.05, "lon": -118.24, "device_id": "d1", "user_agent": "Mozilla/5.0", "status": "success"},
    ]
    res = correlate_events(events, sample_rules())
    assert len(res) == 1
    assert res[0]["severity"] == "LOW"


def test_impossible_travel_with_failures_and_new_device_is_high():
    events = [
        {"ts": "2026-12-16T09:00:00Z", "user": "u2", "ip": "73.1.1.1", "asn": "AS7922", "country": "US", "lat": 37.33, "lon": -121.88, "device_id": "d2", "user_agent": "Mozilla/5.0", "status": "success"},
        {"ts": "2026-12-16T09:08:00Z", "user": "u2", "ip": "185.220.1.1", "asn": "AS205100", "country": "NL", "lat": 52.36, "lon": 4.90, "device_id": "unknown", "user_agent": "curl/8.0", "status": "failure"},
        {"ts": "2026-12-16T09:09:00Z", "user": "u2", "ip": "185.220.1.1", "asn": "AS205100", "country": "NL", "lat": 52.36, "lon": 4.90, "device_id": "unknown", "user_agent": "curl/8.0", "status": "failure"},
        {"ts": "2026-12-16T09:10:00Z", "user": "u2", "ip": "185.220.1.1", "asn": "AS205100", "country": "NL", "lat": 52.36, "lon": 4.90, "device_id": "unknown", "user_agent": "curl/8.0", "status": "failure"},
        {"ts": "2026-12-16T09:11:00Z", "user": "u2", "ip": "185.220.1.1", "asn": "AS205100", "country": "NL", "lat": 52.36, "lon": 4.90, "device_id": "unknown", "user_agent": "curl/8.0", "status": "success"},
    ]
    res = correlate_events(events, sample_rules())
    assert len(res) == 1
    assert res[0]["severity"] == "HIGH"
    assert res[0]["risk_score"] >= 65
