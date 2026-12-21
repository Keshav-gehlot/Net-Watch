"""Tests for backend/threat_intel.py with all HTTP and DNS network calls faked."""
import os
import sys
from types import SimpleNamespace

import dns.resolver
import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
from threat_intel import ThreatIntelligence  # noqa: E402


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


@pytest.fixture(autouse=True)
def block_real_network(monkeypatch):
    """Ensure tests never touch real HTTP or DNS networks unless explicitly mocked."""
    def fail_network(*args, **kwargs):
        raise AssertionError(f"Unexpected real network call: args={args}, kwargs={kwargs}")

    monkeypatch.setattr(requests, "get", fail_network)
    monkeypatch.setattr(requests, "post", fail_network)
    monkeypatch.setattr(dns.resolver, "resolve", fail_network)
    monkeypatch.setattr("time.sleep", lambda *_args, **_kwargs: None)


@pytest.fixture
def intel():
    return ThreatIntelligence({
        "virustotal_api_key": "fake-vt-key",
        "dnsdumpster_api_key": "fake-dd-key",
    })


def _install_fake_dns(monkeypatch, records):
    """Patch dns.resolver.resolve using a {(qname, rdtype): list_of_records} mapping."""
    calls = []

    def fake_resolve(qname, rdtype="A", *args, **kwargs):
        key = (str(qname).rstrip("."), rdtype)
        calls.append(key)
        if key not in records:
            raise dns.resolver.NXDOMAIN()
        return records[key]

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)
    return calls


# --- Phishing heuristics & typosquatting ---

def test_phishing_heuristics_clean_domain(intel):
    res = intel.phishing_heuristics("example.com")
    assert res["is_suspicious"] is False
    assert res["score"] == 0
    assert res["indicators"] == []


def test_phishing_heuristics_keywords_and_suspicious_tld(intel):
    res = intel.phishing_heuristics("secure-login-verify.tk")
    assert res["is_suspicious"] is True
    assert "suspicious_keywords" in res["indicators"]
    assert "suspicious_tld" in res["indicators"]
    assert set(res["details"]["keywords"]) == {"secure", "login", "verify"}
    # 3 keywords * 5 + suspicious_tld (10) + suspicious_pattern (10: a-b-c or verify.*login)
    assert res["score"] >= 25


def test_phishing_heuristics_typosquatting_techniques(intel):
    # Edit distance against paypal.com
    edit = intel._check_typosquatting("paypall.com")
    assert edit["is_typosquatting"] is True
    assert edit["target_domain"] == "paypal.com"
    assert edit["technique"] == "edit_distance"

    # Subdomain spoofing
    sub = intel._check_typosquatting("paypal.com.evil.org")
    assert sub["is_typosquatting"] is True
    assert sub["target_domain"] == "paypal.com"
    assert sub["technique"] == "subdomain_spoofing"

    # TLD substitution
    tld = intel._check_typosquatting("paypal.net")
    assert tld["is_typosquatting"] is True
    assert tld["target_domain"] == "paypal.com"
    assert tld["technique"] == "tld_substitution"


def test_phishing_heuristics_ip_shortener_homograph_and_length(intel):
    ip_res = intel.phishing_heuristics("192.0.2.10")
    assert "ip_as_domain" in ip_res["indicators"]
    assert ip_res["score"] >= 15

    short_res = intel.phishing_heuristics("bit.ly")
    assert "url_shortener" in short_res["indicators"]

    # Cyrillic 'а' (U+0430) spoofing 'a'
    homo_res = intel.phishing_heuristics("p\u0430ypal.com")
    assert "homograph_attack" in homo_res["indicators"]
    assert homo_res["score"] >= 25

    long_res = intel.phishing_heuristics("a" * 52 + ".example.com")
    assert "long_domain" in long_res["indicators"]


# --- DNS reconnaissance & caching ---

def test_dns_reconnaissance_collects_records_and_caches(monkeypatch, intel):
    soa = SimpleNamespace(
        mname="ns1.example.com.",
        rname="hostmaster.example.com.",
        serial=2026122101,
        refresh=3600,
        retry=600,
        expire=86400,
        minimum=300,
    )
    mx = SimpleNamespace(preference=10, exchange="mail.example.com.")
    records = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
        ("example.com", "MX"): [mx],
        ("example.com", "TXT"): ['"v=spf1 -all"'],
        ("example.com", "NS"): ["ns1.example.com."],
        ("example.com", "SOA"): [soa],
        ("34.216.184.93.in-addr.arpa", "PTR"): ["example.com."],
    }
    calls = _install_fake_dns(monkeypatch, records)

    first = intel.dns_reconnaissance("example.com")
    assert first["a_records"] == ["93.184.216.34"]
    assert first["mx_records"] == ["10 mail.example.com."]
    assert first["txt_records"] == ['"v=spf1 -all"']
    assert first["soa_record"]["serial"] == 2026122101
    assert first["ptr_records"] == ["example.com."]

    call_count_after_first = len(calls)
    second = intel.dns_reconnaissance("example.com")
    assert second == first
    assert len(calls) == call_count_after_first  # served from dns_cache


# --- VirusTotal domain/IP lookups, caching, rate limit, retries ---

def test_virustotal_domain_lookup_parses_and_caches(monkeypatch, intel):
    http_calls = []

    def fake_get(url, headers=None, timeout=None, **kwargs):
        http_calls.append((url, headers, timeout))
        return FakeResponse(200, {
            "data": {
                "last_modification_date": 1700000000,
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 4,
                        "suspicious": 1,
                        "harmless": 60,
                        "undetected": 5,
                    },
                    "last_analysis_results": {
                        "EngineA": {"category": "malicious", "result": "phishing"},
                    },
                    "categories": {"EngineA": "phishing"},
                    "reputation": -42,
                },
            }
        })

    monkeypatch.setattr(requests, "get", fake_get)

    first = intel.virustotal_domain_lookup("evil.example")
    assert first["scanned"] is True
    assert first["malicious_count"] == 4
    assert first["suspicious_count"] == 1
    assert first["clean_count"] == 65
    assert first["total_engines"] == 70
    assert first["reputation"] == -42
    assert first["engines"]["EngineA"]["category"] == "malicious"
    assert http_calls[0][1]["x-apikey"] == "fake-vt-key"

    # Second call within TTL hits reputation_cache
    second = intel.virustotal_domain_lookup("evil.example")
    assert second == first
    assert len(http_calls) == 1


def test_virustotal_rate_limit_blocks_fifth_request(monkeypatch, intel):
    http_calls = []

    def fake_get(url, headers=None, timeout=None, **kwargs):
        http_calls.append(url)
        return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {}}}})

    monkeypatch.setattr(requests, "get", fake_get)

    for i in range(4):
        res = intel.virustotal_domain_lookup(f"d{i}.example")
        assert res["scanned"] is True

    fifth = intel.virustotal_domain_lookup("d4.example")
    assert fifth["scanned"] is False
    assert len(http_calls) == 4


def test_vt_request_retries_on_timeout_then_succeeds(monkeypatch, intel):
    attempts = []

    def fake_get(url, headers=None, timeout=None, **kwargs):
        attempts.append(timeout)
        if len(attempts) < 3:
            raise requests.exceptions.Timeout("timed out")
        return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}})

    monkeypatch.setattr(requests, "get", fake_get)

    res = intel.virustotal_domain_lookup("flaky.example")
    assert attempts == [5, 10, 15]
    assert res["scanned"] is True
    assert res["malicious_count"] == 1


def test_vt_request_returns_none_on_request_exception(monkeypatch, intel):
    def fake_get(url, headers=None, timeout=None, **kwargs):
        raise requests.exceptions.ConnectionError("connection refused")

    monkeypatch.setattr(requests, "get", fake_get)

    assert intel._make_vt_request("https://example.invalid", {}) is None


# --- End-to-end analyze_domain scoring & threat levels ---

def test_analyze_domain_benign_vs_high_risk(monkeypatch):
    intel = ThreatIntelligence({
        "virustotal_api_key": "fake-vt-key",
        "dnsdumpster_api_key": "",
    })

    _install_fake_dns(monkeypatch, {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "MX"): ["10 mail.example.com."],
        ("paypall.com", "A"): ["185.220.100.5"],
    })

    def fake_get(url, headers=None, timeout=None, **kwargs):
        if "/domains/paypall.com" in url:
            return FakeResponse(200, {
                "data": {"attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 50}}}
            })
        if "/ip_addresses/185.220.100.5" in url:
            return FakeResponse(200, {
                "data": {"attributes": {"last_analysis_stats": {"malicious": 3, "harmless": 20}}}
            })
        return FakeResponse(200, {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}
        })

    monkeypatch.setattr(requests, "get", fake_get)

    benign = intel.analyze_domain("example.com")
    assert benign["threat_level"] == "BENIGN"
    assert benign["risk_score"] == 0

    high = intel.analyze_domain("paypall.com")
    assert high["threat_level"] == "HIGH"
    # VT domain (+50) + typosquatting (+20) + suspicious_ip_range (+15) + VT IP (+20) + no_mx (+5)
    assert high["risk_score"] >= 70
    assert "malware" in high["threat_types"]
    assert "typosquatting" in high["threat_types"]
    assert "suspicious_ip_range" in high["threat_types"]
    assert "malicious_ip" in high["threat_types"]
    assert 0.0 < high["confidence"] <= 1.0


def test_check_domain_reputation_fast_flux_and_suspicious_txt(intel):
    dns_info = {
        "a_records": [f"198.51.100.{i}" for i in range(1, 7)],
        "mx_records": [],
        "txt_records": ["Send bitcoin now for urgent unlock"],
    }
    # Disable VT key so no IP HTTP calls are attempted
    intel.virustotal_api_key = ""
    rep = intel.check_domain_reputation("flux.example", dns_info)
    assert rep["is_suspicious"] is True
    assert "multiple_a_records" in rep["indicators"]
    assert "no_mx_records" in rep["indicators"]
    assert "suspicious_txt_record" in rep["indicators"]
    assert rep["score"] == 25  # 10 + 5 + 10


# --- URL, IP, and File Hash analysis ---

def test_analyze_url_flags_suspicious_path_params_and_shortener(monkeypatch, intel):
    intel.virustotal_api_key = ""
    intel.dnsdumpster_api_key = ""
    _install_fake_dns(monkeypatch, {("bit.ly", "A"): ["67.199.248.10"], ("bit.ly", "MX"): ["10 mx.bit.ly"]})

    res = intel.analyze_url("https://bit.ly/account/login?redirect=https://evil.example&a=1")
    spec = res["url_specific"]
    assert spec["has_suspicious_path"] is True
    assert spec["has_suspicious_params"] is True
    assert spec["uses_url_shortener"] is True
    assert spec["param_count"] == 2
    assert "url_shortener" in res["domain_analysis"]["threat_types"]


def test_analyze_ip_malicious_and_clean(monkeypatch, intel):
    _install_fake_dns(monkeypatch, {
        ("5.100.220.185.in-addr.arpa", "PTR"): ["exit.tor.example."],
        ("8.8.8.8.in-addr.arpa", "PTR"): ["dns.google."],
    })

    def fake_get(url, headers=None, timeout=None, **kwargs):
        if "185.220.100.5" in url:
            return FakeResponse(200, {
                "data": {"attributes": {"last_analysis_stats": {"malicious": 6, "suspicious": 0, "harmless": 14}}}
            })
        return FakeResponse(200, {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 80}}}
        })

    monkeypatch.setattr(requests, "get", fake_get)

    bad = intel.analyze_ip("185.220.100.5")
    assert bad["reputation"] == "malicious"
    assert bad["reverse_dns"] == "exit.tor.example."
    assert bad["confidence_score"] == pytest.approx(6 / 20)
    assert "malware" in bad["threat_categories"]

    good = intel.analyze_ip("8.8.8.8")
    assert good["reputation"] == "clean"
    assert good["reverse_dns"] == "dns.google."
    assert good["confidence_score"] == 0.0


def test_analyze_file_hash_parses_file_info(monkeypatch, intel):
    def fake_get(url, headers=None, timeout=None, **kwargs):
        return FakeResponse(200, {
            "data": {
                "attributes": {
                    "meaningful_name": "dropper.exe",
                    "size": 4096,
                    "type_description": "Win32 EXE",
                    "first_submission_date": 1700000000,
                    "last_modification_date": 1700000100,
                    "last_analysis_stats": {"malicious": 12, "suspicious": 2, "undetected": 46},
                }
            }
        })

    monkeypatch.setattr(requests, "get", fake_get)

    res = intel.analyze_file_hash("a" * 64)
    assert res["reputation"] == "malicious"
    assert res["confidence_score"] == pytest.approx(12 / 60)
    assert res["file_info"]["name"] == "dropper.exe"
    assert res["file_info"]["size"] == 4096
    assert res["file_info"]["type"] == "Win32 EXE"


# --- DNSDumpster API, errors, and fallback ---

def test_dnsdumpster_lookup_success_and_error_codes(monkeypatch, intel):
    def fake_get(url, headers=None, timeout=None, **kwargs):
        if url.endswith("/good.example"):
            return FakeResponse(200, {
                "a": [
                    {"host": "good.example", "ips": [{"ip": "93.184.216.34"}]},
                    {"host": "api.good.example", "ips": [{"ip": "93.184.216.35"}]},
                ],
                "mx": [{"host": "mail.good.example"}],
                "txt": ["v=spf1 -all"],
            })
        if url.endswith("/unauth.example"):
            return FakeResponse(401)
        if url.endswith("/ratelimited.example"):
            return FakeResponse(429)
        return FakeResponse(404)

    monkeypatch.setattr(requests, "get", fake_get)

    ok = intel.dnsdumpster_lookup("good.example")
    assert ok["scanned"] is True
    assert ok["subdomains"] == ["api.good.example"]
    assert len(ok["host_records"]) == 2
    assert ok["mx_records"] == ["mail.good.example"]
    assert ok["txt_records"] == ["v=spf1 -all"]

    assert "Invalid" in intel._dnsdumpster_api_call("unauth.example")["error"]
    assert "rate limit" in intel._dnsdumpster_api_call("ratelimited.example")["error"]
    assert "not found" in intel._dnsdumpster_api_call("missing.example")["error"]


def test_dnsdumpster_timeout_falls_back_to_dns(monkeypatch, intel):
    timeouts_seen = []

    def fake_get(url, headers=None, timeout=None, **kwargs):
        timeouts_seen.append(timeout)
        raise requests.exceptions.Timeout("dd timeout")

    monkeypatch.setattr(requests, "get", fake_get)
    _install_fake_dns(monkeypatch, {
        ("fallback.example", "A"): ["203.0.113.10"],
        ("www.fallback.example", "A"): ["203.0.113.11"],
    })

    res = intel.dnsdumpster_lookup("fallback.example")
    assert timeouts_seen == [5, 10]
    assert res["fallback_used"] is True
    assert res["scanned"] is True
    assert "www.fallback.example" in res["subdomains"]


def test_enhanced_dnsdumpster_fallback_is_passive(monkeypatch):
    intel = ThreatIntelligence({"dnsdumpster_api_key": ""})
    _install_fake_dns(monkeypatch, {
        ("passive.example", "A"): ["198.51.100.2"],
        ("passive.example", "MX"): [SimpleNamespace(exchange="mail.passive.example.")],
        ("passive.example", "TXT"): ['"v=spf1 -all"'],
    })

    def fake_get(url, timeout=None, **kwargs):
        if "ip-api.com" in url:
            return FakeResponse(200, {
                "status": "success",
                "country": "Testland",
                "regionName": "TestRegion",
                "city": "TestCity",
                "isp": "TestISP",
                "org": "TestOrg",
            })
        if "ipinfo.io" in url:
            return FakeResponse(200, {"org": "AS64500 Example ASN"})
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(requests, "get", fake_get)

    res = intel.get_comprehensive_dns_analysis("passive.example")
    dd = res["dnsdumpster"]
    assert dd["fallback_used"] is True
    assert dd["a_records"][0]["asn"] == "AS64500"
    assert dd["a_records"][0]["country"] == "Testland"
    assert dd["services"] == []
    assert intel.scan_open_services("198.51.100.2") == []
