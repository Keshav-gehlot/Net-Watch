"""Tests for backend/analyzer.py detectors, driven with explicit timestamps."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
from analyzer import NetworkAnalyzer  # noqa: E402


class FakeDB:
    def __init__(self):
        self.threats = []

    def insert_threat(self, alert):
        self.threats.append(alert)

    def get_statistics(self):
        return {}

    def get_threats(self, limit=100, active_only=True):
        return []


class FakeIntel:
    def virustotal_ip_lookup(self, ip):
        return {}  # offline: never calls the network


@pytest.fixture
def an():
    return NetworkAnalyzer({}, FakeDB(), FakeIntel())


def types(an):
    return [t["type"] for t in an.db.threats]


T0 = 1_700_000_000.0


def test_port_scan_alerts_on_many_ports_in_window(an):
    for i, port in enumerate(range(1000, 1012)):
        an._detect_port_scan("10.0.0.5", "10.0.0.9", port, T0 + i)
    assert types(an) == ["port_scan"]
    assert an.db.threats[0]["details"]["unique_ports"] >= 10


def test_port_scan_ignores_ports_spread_beyond_window(an):
    # 12 distinct ports, one every 2 minutes: never 10 inside a 60 s window.
    for i, port in enumerate(range(1000, 1012)):
        an._detect_port_scan("10.0.0.5", "10.0.0.9", port, T0 + 120 * i)
    assert types(an) == []


def test_port_scan_cooldown_suppresses_repeat(an):
    for i, port in enumerate(range(1000, 1015)):
        an._detect_port_scan("10.0.0.5", "10.0.0.9", port, T0 + i)
    assert types(an).count("port_scan") == 1


def test_ddos_threshold(an):
    an.ddos_config = {"pps_threshold": 5, "time_window": 10, "enabled": True}
    for i in range(49):                      # 4.9 pps: below threshold
        an._detect_ddos("10.0.0.7", T0 + i * 0.2)
    assert types(an) == []
    an._detect_ddos("10.0.0.7", T0 + 9.9)    # 50 packets in 10 s = 5 pps
    assert types(an) == ["ddos"]


def test_rapid_connections_alert(an):
    for i in range(101):
        an._analyze_behavior({"src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "protocol": "TCP"}, T0 + i * 0.1)
    assert "suspicious_behavior" in types(an)


def test_slow_connections_do_not_count_as_rapid(an):
    # 150 connections, one per minute: never more than 100 within 60 s.
    for i in range(150):
        an._analyze_behavior({"src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "protocol": "TCP"}, T0 + i * 60)
    assert "suspicious_behavior" not in types(an)


def test_beaconing_regular_interval(an):
    for i in range(6):
        an._detect_beaconing("10.0.0.5", "203.0.113.4", T0 + i * 300)
    assert types(an) == ["beaconing"]


def test_beaconing_irregular_interval_ignored(an):
    for t in [0, 90, 700, 760, 2000, 2100]:
        an._detect_beaconing("10.0.0.5", "203.0.113.4", T0 + t)
    assert types(an) == []


def test_rare_protocol_and_whitelist(an):
    an._detect_rare_protocols("10.0.0.5", "10.0.0.9", "HTTPS", 443, T0)
    assert types(an) == []
    an._detect_rare_protocols("10.0.0.5", "10.0.0.9", "GRE", None, T0)
    assert types(an) == ["rare_protocol"]


def test_analyze_packet_ignores_incomplete_packets(an):
    an.analyze_packet({"protocol": "TCP"})
    assert types(an) == []


MIB = 1024 * 1024
A, B = "10.0.0.5", "198.51.100.7"


def send(an, t, nbytes, src=A, dst=B):
    an._detect_data_exfiltration({"src_ip": src, "dst_ip": dst, "length": nbytes}, t)


def test_exfil_sustained_high_rate_alerts(an):
    for s in range(301):                     # 2 MiB/s for 5 minutes
        send(an, T0 + s, 2 * MIB)
    assert types(an) == ["data_exfiltration"]
    assert an.db.threats[0]["details"]["duration"] == 300


def test_exfil_not_diluted_by_long_quiet_history(an):
    # An hour of light traffic must not hide a later 5-minute 2 MiB/s transfer
    # (lifetime averaging did exactly that).
    for s in range(0, 3600, 10):
        send(an, T0 + s, 1000)
    for s in range(3600, 3901):
        send(an, T0 + s, 2 * MIB)
    assert types(an) == ["data_exfiltration"]


def test_exfil_old_bytes_leave_the_window(an):
    an.exfil_config = {"time_window": 60, "bytes_per_second": MIB}
    send(an, T0, 100 * MIB)                  # 100 MiB/60 s = 1.67 MiB/s -> alert
    assert types(an) == ["data_exfiltration"]
    an.recent_alerts.clear()                 # drop cooldown; only the window matters now
    send(an, T0 + 61, 10)                    # burst has aged out
    assert types(an) == ["data_exfiltration"]
    assert an.exfiltration_tracker[f"exfil_{A}_{B}"]["bytes"] == 10


def test_exfil_below_threshold_and_per_pair(an):
    for s in range(400):                     # 0.9 MiB/s to each of two hosts
        send(an, T0 + s, int(0.9 * MIB), dst="198.51.100.7")
        send(an, T0 + s, int(0.9 * MIB), dst="198.51.100.8")
    assert types(an) == []
