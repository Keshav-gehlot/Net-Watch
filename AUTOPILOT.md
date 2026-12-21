# AUTOPILOT — NetWatcher

Scope: keep this as the packet/phishing monitor, separate from PHANTOM. Authorised lab networks only.

## Queue
- [x] 1. Fix detector windowing (port scan counted ports outside the window; rapid-connection check could never fire), add offline detector tests and CI.
- [x] 2. Exfiltration detector: totals are lifetime (`start_time` never resets) — move to a sliding window and add tests.
- [x] 3. Lint cleanup of the rest of `backend/` (pyflakes), then widen CI to the whole package.
- [x] 4. Test suite for the phishing/threat-intel analyser with network calls faked.
- [x] 5. Guardrail: refuse to sniff unless the interface is listed in config as authorised; document it in README.
- [x] 6. README: setup, config, what each detector flags and its thresholds.

## Run log
- 2026-12-21 (IST) · app · documented setup, config.json/.env, authorised-interface guardrail, and exact detector/threat-intel thresholds from code in README.md · e234879 · tests: pass · skills: none · next: none · blockers: none
- 2026-12-21 (IST) · app · added network.authorised_interfaces guardrail to PacketSniffer and /api/start_capture (403 on unauthorised), defaulted config.json to [], added 11 allowed/refused tests in tests/test_sniffer.py, and documented guardrail in README · 5f9fcea · tests: pass · skills: none · next: task 6 (README setup, config, detector thresholds) · blockers: none
- 2026-12-21 (IST) · app · added offline test suite for ThreatIntelligence in tests/test_threat_intel.py (17 tests, HTTP and DNS faked) and updated CI workflow dependencies · b5bfefe · tests: pass · skills: none · next: task 5 (authorised-interface sniffer guardrail) · blockers: none
- 2026-12-14 (IST) · sprint · pyflakes-clean backend/ (explicit scapy imports, fixed missing `import sys` in sniffer, unused imports removed, scan_open_services documented as intentionally passive), flask-cors added to requirements, CI now lints backend/ + tests/ (planted missing-import fault fails lint) · d2fb70e · tests: pass · skills: anthropic-skills:ponytail · next: task 4 (threat-intel analyser tests, network faked) · blockers: none
- 2026-12-14 (IST) · sprint · exfiltration detector moved to a 300 s sliding window (configurable), idle trackers evicted, 4 new tests (3 fail on old code; planted no-prune fault caught by 2) · 76bbea8 · tests: pass · skills: anthropic-skills:ponytail · next: task 3 (pyflakes cleanup of backend/, widen CI) · blockers: none
- 2026-12-05 · app · detector windowing fixes + 10 tests + CI (pytest, pyflakes on analyzer) · fbb9874 · 10 passed (2 fail on old code) · engineering:testing-strategy, anthropic-skills:ponytail · next: task 2 · blockers: none
