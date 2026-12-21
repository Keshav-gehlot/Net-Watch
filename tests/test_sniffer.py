"""Tests for backend/sniffer.py authorised-interface guardrail and capture startup."""
import os
import sys
import threading

import pytest

BACKEND_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend")
sys.path.insert(0, BACKEND_DIR)

import app as app_module  # noqa: E402
import sniffer as sniffer_module  # noqa: E402


class DummyDB:
    def __init__(self):
        self.packets = []

    def insert_packet(self, packet_info):
        self.packets.append(packet_info)

    def get_packets(self, limit=10000, filters=None):
        return []


class DummyAnalyzer:
    def __init__(self):
        self.packets = []

    def analyze_packet(self, packet_info):
        self.packets.append(packet_info)


def make_sniffer(network_cfg):
    return sniffer_module.PacketSniffer(network_cfg, DummyDB(), DummyAnalyzer())


@pytest.mark.parametrize(
    "network_cfg",
    [
        {"interface": "eth0"},
        {"interface": "eth0", "authorised_interfaces": []},
        {"interface": "eth0", "authorised_interfaces": ["lo", "wlan0"]},
        {"interface": "eth0", "authorised_interfaces": ["*"]},
        {"interface": "eth0", "authorised_interfaces": ["any"]},
        {"interface": "", "authorised_interfaces": ["eth0"]},
        {"interface": "   ", "authorised_interfaces": ["eth0"]},
    ],
)
def test_start_capture_refuses_unauthorised_interface(monkeypatch, network_cfg):
    sniff_calls = []
    monkeypatch.setattr(sniffer_module, "sniff", lambda **kw: sniff_calls.append(kw))

    sn = make_sniffer(network_cfg)
    with pytest.raises(PermissionError, match="unauthorised interface"):
        sn.start_capture()

    assert sn.running is False
    assert sn.capture_thread is None
    assert sn.processing_thread is None
    assert sniff_calls == []


def test_capture_packets_refuses_mutated_unauthorised_interface(monkeypatch):
    sniff_calls = []
    monkeypatch.setattr(sniffer_module, "sniff", lambda **kw: sniff_calls.append(kw))

    sn = make_sniffer({"interface": "eth0", "authorised_interfaces": ["eth0"]})
    sn.interface = "wlan0"
    sn.running = True

    with pytest.raises(PermissionError, match="unauthorised interface"):
        sn._capture_packets()

    assert sn.running is False
    assert sniff_calls == []


def test_start_capture_allows_authorised_interface(monkeypatch):
    sniff_called = threading.Event()
    sniff_kwargs = []

    def fake_sniff(**kwargs):
        sniff_kwargs.append(kwargs)
        sniff_called.set()

    monkeypatch.setattr(sniffer_module, "sniff", fake_sniff)

    sn = make_sniffer({"interface": "eth0", "authorised_interfaces": ["lo", "eth0"]})
    try:
        sn.start_capture()
        assert sniff_called.wait(timeout=2.0)
        assert sn.running is True
        assert sniff_kwargs[0]["iface"] == "eth0"
    finally:
        sn.stop_capture()

    assert sn.running is False


def test_authorized_interfaces_alias_supported(monkeypatch):
    sniff_called = threading.Event()
    monkeypatch.setattr(sniffer_module, "sniff", lambda **kw: sniff_called.set())

    sn = make_sniffer({"interface": "lab0", "authorized_interfaces": ["lab0"]})
    try:
        sn.start_capture()
        assert sniff_called.wait(timeout=2.0)
        assert sn.is_interface_authorised("lab0") is True
    finally:
        sn.stop_capture()


def test_api_start_capture_refuses_and_allows_interfaces(monkeypatch, tmp_path):
    monkeypatch.setenv("ENABLE_RATE_LIMITING", "false")
    monkeypatch.setattr(sniffer_module, "sniff", lambda **kw: None)

    config = {
        "network": {
            "interface": "eth0",
            "authorised_interfaces": ["eth0"],
        },
        "database": {
            "type": "sqlite",
            "path": str(tmp_path / "netwatcher_test.db"),
        },
        "detection": {},
        "phishing": {},
    }
    env_config = {
        "FLASK_SECRET_KEY": "test-secret-key",
        "VIRUSTOTAL_API_KEY": "",
        "DNSDUMPSTER_API_KEY": "",
    }

    api = app_module.NetWatcherAPI(config, env_config)
    try:
        client = api.app.test_client()
        login_resp = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": os.environ.get("NETWATCHER_ADMIN_PASSWORD", "admin123")},
        )
        assert login_resp.status_code == 200
        auth_data = login_resp.get_json()
        headers = {
            "Authorization": f"Bearer {auth_data['session_id']}",
            "X-CSRF-Token": auth_data["csrf_token"],
        }

        # Refused when requesting an interface not in authorised_interfaces
        refused = client.post("/api/start_capture", json={"interface": "wlan0"}, headers=headers)
        assert refused.status_code == 403
        assert refused.get_json()["status"] == "forbidden"
        assert api.sniffer.interface == "eth0"
        assert api.sniffer.running is False

        # Allowed when requesting an authorised interface
        called = []
        monkeypatch.setattr(api.sniffer, "start_capture", lambda: called.append(api.sniffer.interface))
        allowed = client.post("/api/start_capture", json={"interface": "eth0"}, headers=headers)
        assert allowed.status_code == 200
        assert allowed.get_json()["status"] == "started"
        assert called == ["eth0"]
    finally:
        api.db.close()
