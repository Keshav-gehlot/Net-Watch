# NetWatcher - Network Security Monitor

**NetWatcher** is a passive network security monitor combining Scapy packet capture, real-time anomaly detection, and phishing/threat-intelligence analysis with both a Flask/Socket.IO web dashboard and a curses CLI.

> **Authorised Lab Networks Only:** NetWatcher is passive (active port scanning in `scan_open_services` is intentionally unimplemented) and refuses to sniff packets unless the target interface is explicitly listed in `network.authorised_interfaces`.

---

## Setup

### Prerequisites
- **Python 3.8+** (tested on Python 3.12 in CI and Python 3.14 locally)
- **Administrator / Root privileges** for live packet capture (omit if running with `--no-capture`)
- **Authorised network interface** explicitly allowlisted in `config.json`

### Installation
1. **Clone the repository and install dependencies:**
   ```bash
   git clone <repository-url>
   cd NetWatcher
   pip install -r requirements.txt
   ```
   If using the repository virtual environment on Windows (`.venv_new`):
   ```powershell
   .\.venv_new\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Create `.env` from `.env.example`:**
   ```bash
   cp .env.example .env
   ```
   Edit `.env` to set API keys (`VIRUSTOTAL_API_KEY`, `DNSDUMPSTER_API_KEY`), Flask secret key (`FLASK_SECRET_KEY`), and user passwords (`NETWATCHER_ADMIN_PASSWORD`, `NETWATCHER_ANALYST_PASSWORD`, `NETWATCHER_VIEWER_PASSWORD`).

3. **Allowlist your lab interface in `config.json`:**
   `config.json` ships with `"authorised_interfaces": []` (fail-closed). Before capturing packets, add the exact interface name(s) you are authorised to monitor:
   ```json
   "network": {
     "interface": "eth0",
     "authorised_interfaces": ["eth0"],
     "capture_filter": "",
     "promiscuous_mode": true,
     "buffer_size": 65536
   }
   ```

4. **Run NetWatcher:**
   - **Web Dashboard** (default host `0.0.0.0`, port `5000`):
     ```bash
     python main.py --mode web
     ```
   - **CLI Interface:**
     ```bash
     python main.py --mode cli --interface eth0
     ```
   - **Interactive Quick Start Wizard:**
     ```bash
     python start.py
     ```

### CLI Options (`main.py`)
```text
python main.py [OPTIONS]
  --mode {web,cli}        Interface mode (default: web)
  --config FILE           Configuration file path (default: config.json)
  --interface INTERFACE   Network interface to capture on (overrides config.network.interface)
  --host HOST             Web server host (overrides config.api.host)
  --port PORT             Web server port (overrides config.api.port)
  --debug                 Enable debug logging
  --no-capture            Start without packet capture
  --version               Show version (NetWatcher 1.0.0)
```

### Running Tests & Lint
```bash
pip install pytest pyflakes -r requirements.txt
python -m pyflakes backend/ tests/
python -m pytest -q tests
```

---

## Configuration

### `config.json`
Every key below reflects the defaults read by `backend/sniffer.py`, `backend/analyzer.py`, `backend/threat_intel.py`, `backend/database.py`, and `main.py`:

```json
{
  "network": {
    "interface": "eth0",
    "authorised_interfaces": [],
    "capture_filter": "",
    "promiscuous_mode": true,
    "buffer_size": 65536
  },
  "detection": {
    "port_scan": {
      "threshold_ports": 10,
      "time_window": 60,
      "enabled": true
    },
    "ddos": {
      "pps_threshold": 1000,
      "time_window": 10,
      "enabled": true
    },
    "rare_protocols": {
      "enabled": true,
      "whitelist": ["HTTP", "HTTPS", "DNS", "SSH", "FTP"]
    },
    "exfiltration": {
      "time_window": 300,
      "bytes_per_second": 1048576
    }
  },
  "phishing": {
    "suspicious_keywords": [
      "secure", "verify", "urgent", "suspended",
      "click", "update", "confirm", "account",
      "login", "bank", "paypal", "amazon"
    ],
    "typosquatting_threshold": 0.8,
    "enabled": true
  },
  "database": {
    "type": "sqlite",
    "path": "data/netwatcher.db",
    "mysql": {
      "host": "localhost",
      "port": 3306,
      "user": "netwatcher",
      "password": "",
      "database": "netwatcher"
    }
  },
  "api": {
    "host": "0.0.0.0",
    "port": 5000,
    "debug": false
  },
  "logging": {
    "level": "INFO",
    "file": "logs/netwatcher.log",
    "max_size": 10485760,
    "backup_count": 5
  },
  "export": {
    "pcap_rotation_size": 100,
    "auto_export": true,
    "formats": ["pcap", "csv", "json"]
  }
}
```

#### Authorised Interface Guardrail
- `PacketSniffer` reads `network.authorised_interfaces` (also accepting the `authorized_interfaces` spelling alias).
- If the list is omitted, empty (`[]`), or does not contain the exact target `interface` name (wildcards like `"*"` or `"any"` are not treated as wildcards), `start_capture()` and `_capture_packets()` raise `PermissionError` without calling Scapy `sniff()`, and `POST /api/start_capture` returns HTTP `403`.
- Capture queue capacity is `10000` packets, sniffer session timeout is `300` s, and PPS statistics use a `10` s window (`maxlen=1000` timestamps).

### Environment Variables (`.env`)
| Variable | Default | Purpose |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | `""` | VirusTotal API v3 key (overrides `config.json` in `main.py`) |
| `DNSDUMPSTER_API_KEY` | `""` | DNSDumpster API key (falls back to passive DNS resolution if empty) |
| `FLASK_SECRET_KEY` | `dev-key-change-in-production` | Flask session and CSRF secret |
| `NETWATCHER_ASYNC_MODE` | `threading` | Flask-SocketIO async mode (`threading`, `eventlet`, `gevent`, `auto`) |
| `NETWATCHER_ADMIN_PASSWORD` | `admin123` | Admin user password |
| `NETWATCHER_ANALYST_PASSWORD` | `analyst123` | Analyst user password |
| `NETWATCHER_VIEWER_PASSWORD` | `viewer123` | Viewer user password |
| `ENABLE_RATE_LIMITING` | `true` | Enable per-IP API rate limiting |
| `MAX_REQUESTS_PER_MINUTE` | `60` | Sliding-window (`60` s) API request cap per client IP |
| `ENABLE_CSRF_PROTECTION` | `true` | Require `X-CSRF-Token` on `POST`/`PUT`/`DELETE`/`PATCH` |
| `SESSION_TIMEOUT` | `86400` | Session TTL in seconds (24 hours) |
| `SECURE_COOKIES` | `false` | Secure cookie flag |
| `DB_HOST` / `DB_PORT` / `DB_USER` / `DB_PASSWORD` / `DB_NAME` | `localhost` / `3306` / `netwatcher` / `""` / `netwatcher` | MySQL connection settings when `database.type` is `mysql` |

---

## Detectors & Exact Thresholds

### 1. Network Anomaly Detectors (`backend/analyzer.py`)
All detectors share a base `alert_cooldown` of `300` s (5 minutes). Idle tracker entries older than `3600` s (1 hour) are evicted every `300` s. Whenever an alert includes `target_ip` and VirusTotal reports `malicious_count > 0` for that IP, `_generate_alert` adds `+20` to `risk_score`.

| Detector (`type`) | What it flags | Condition & Default Thresholds | Cooldown | Risk Score & Confidence |
|---|---|---|---|---|
| **Port Scan** (`port_scan`) | One `src_ip` probing many distinct `dst_port` values on one `dst_ip` within a sliding window | `unique_ports >= threshold_ports` (`10`) within `time_window` (`60` s); tracker clears if `unique_ports > threshold_ports * 2` (`20`) | `300` s per `src_ip->dst_ip` | `min(50 + (unique_ports - threshold_ports) * 2, 100)`; confidence `0.8` |
| **DDoS / Flood** (`ddos`) | High packet rate from a single `src_ip` over a sliding window | `packet_count / time_window >= pps_threshold` (`pps_threshold = 1000` pps, `time_window = 10` s) | `300` s per `src_ip` | `min(60 + int((pps - threshold) / 100), 100)`; confidence `0.9` |
| **Rare Protocol** (`rare_protocol`) | Protocols outside `['TCP', 'UDP', 'ICMP'] + whitelist`, or known protocols on unusual ports | Protocol not in `['TCP', 'UDP', 'ICMP'] + whitelist` (default `whitelist = ["HTTP", "HTTPS", "DNS", "SSH", "FTP"]`), OR known protocol on a non-standard port with `dst_port > 10000` or `dst_port in [1337, 31337, 4444, 6666]` | `300` s per `(src_ip, protocol, dst_port)` | `30`; confidence `0.6` |
| **Rapid Connections** (`suspicious_behavior`: `rapid_connections`) | Burst of packets/connections from `src_ip` to `dst_ip` in a sliding window | `len(conn_times) > 100` within `60` s | Once per `src_ip->dst_ip` tracker (evicted after `3600` s idle) | `40`; confidence `0.7` |
| **C2 Beaconing** (`beaconing`) | Periodic/regular connection intervals between `src_ip` and `dst_ip` over the last hour (`3600` s) | `>= 5` connections (`>= 4` intervals), `60 < avg_interval < 3600` s, and `variance < (avg_interval * 0.1) ** 2` | `600` s (`alert_cooldown * 2`) per `src_ip_dst_ip` | `70`; confidence `0.8` |
| **Data Exfiltration** (`data_exfiltration`) | Sustained high byte volume from `src_ip` to `dst_ip` over a sliding window | `window_bytes / time_window > bytes_per_second` (`time_window = 300` s, `bytes_per_second = 1048576` = 1 MiB/s) | `900` s (`alert_cooldown * 3`) per `src_ip_dst_ip` | `60`; confidence `0.7` |

**Standard Ports Checked by Rare Protocol Detection:**
`HTTP: [80, 8080, 8000]`, `HTTPS: [443, 8443]`, `FTP: [21, 20]`, `SSH: [22]`, `TELNET: [23]`, `SMTP: [25, 587]`, `DNS: [53]`, `DHCP: [67, 68]`, `POP3: [110, 995]`, `IMAP: [143, 993]`, `SNMP: [161, 162]`.

---

### 2. Phishing & Threat-Intelligence Analyser (`backend/threat_intel.py`)

#### Overall Domain Threat Levels (`analyze_domain`)
`risk_score` is the sum of triggered signals below, mapped to threat levels:
- **HIGH:** `risk_score >= 70`
- **MEDIUM:** `risk_score >= 40`
- **LOW:** `risk_score >= 20`
- **BENIGN:** `risk_score < 20`

`confidence` starts at `0.0` and is capped at `1.0` (`+0.3` for VirusTotal `malicious_count > 0`, `+0.1` for DNSDumpster `len(subdomains) > 20`, `+0.2` for phishing heuristics, `+0.1` for domain reputation).

#### External Intelligence & Caching
- **VirusTotal rate limit:** `4` requests per `60` s (`vt_rate_limit = 4`).
- **Cache TTL:** `3600` s (1 hour) for `dns_cache` and `reputation_cache`.
- **VirusTotal retry timeouts:** `max_retries = 2` (3 attempts) with progressive timeouts of `5` s, `10` s, and `15` s.
- **VirusTotal domain lookup (`malicious_count > 0`):** `+50` (`malware`).
- **DNSDumpster lookup:** timeout fallback at `5` s then `10` s to passive DNS resolution; flags `excessive_subdomains` (`+10`) if `len(subdomains) > 20`.

#### Phishing Heuristics (`phishing_heuristics`)
| Indicator | What it flags | Score |
|---|---|---|
| `suspicious_keywords` | Each keyword from `phishing.suspicious_keywords` found in domain | `+5` per match |
| `typosquatting` | Matches any of 15 legitimate domains (`google.com`, `facebook.com`, `amazon.com`, `microsoft.com`, `apple.com`, `netflix.com`, `paypal.com`, `ebay.com`, `instagram.com`, `twitter.com`, `linkedin.com`, `github.com`, `stackoverflow.com`, `wikipedia.org`, `reddit.com`) via `SequenceMatcher` ratio `> typosquatting_threshold` (`0.8`) and `< 1.0`, character substitution (`@`/`4`→`a`, `3`→`e`, `1`/`!`→`i`, `0`→`o`, `$`/`5`→`s`, `9`→`g`, `1`→`l`, `7`→`t`), subdomain spoofing, or TLD substitution | `+20` |
| `ip_as_domain` | Domain string parses as an IPv4/IPv6 address | `+15` |
| `suspicious_tld` | Domain ends with `.tk`, `.ml`, `.ga`, `.cf`, `.click`, `.download`, or `.zip` | `+10` |
| `url_shortener` | Domain contains `bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, or `ow.ly` | `+5` |
| `suspicious_pattern` | Matches `\d{4,}`, `[a-z]-[a-z]-[a-z]`, `[0-9]+[a-z]+[0-9]+`, or `(verify|secure|update|confirm).*(account|login|bank)` | `+10` |
| `long_domain` | `len(domain) > 50` | `+5` |
| `homograph_attack` | Contains Cyrillic lookalike characters (`а`, `е`, `о`, `р`, `с`, `х`) | `+25` |

#### Domain Reputation (`check_domain_reputation`)
| Indicator | What it flags | Score |
|---|---|---|
| `multiple_a_records` | `len(a_records) > 5` (fast-flux indicator) | `+10` |
| `suspicious_ip_range` | Each A-record IP in `185.220.100.0/24` or `185.220.101.0/24` | `+15` per IP |
| `malicious_ip` | Each A-record IP where VirusTotal `malicious_count > 0` | `+20` per IP |
| `no_mx_records` | Domain has no MX records | `+5` |
| `suspicious_txt_record` | Each TXT record containing `bitcoin`, `cryptocurrency`, or `urgent` | `+10` per record |

---

## License & Legal Notice

This project is licensed under the MIT License. Only capture and analyse traffic on networks you own or have explicit authorisation to monitor.
