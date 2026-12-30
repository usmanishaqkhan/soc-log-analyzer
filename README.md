# SOC Log Analyzer

A small, dependency-free Python tool for triaging authentication and web
server logs: it parses log lines, detects common attack patterns, and
produces a readable incident report.

> **Portfolio note (honest labelling):** This is an original portfolio /
> learning project by Usman Ishaq, built to practise SOC-style log analysis.
> It is not production SIEM software, was not used in a real security
> operations centre, and all bundled sample data is **synthetic** (generated
> by `src/generate_sample_logs.py`). No real logs, IPs, users, or incidents
> are included, and no detection-accuracy figures are claimed.

## What it detects

| Detection | Rule (configurable) |
|---|---|
| Brute-force attempts | ≥ N failed logins from one IP within a time window |
| Credential stuffing pattern | One IP failing against many distinct usernames |
| Failed-login spike | Failure rate in a window far above the baseline |
| Success after failures | A successful login from an IP shortly after repeated failures (possible compromise — review first) |
| Suspicious IPs | Ranked by failures, distinct users targeted, and spike involvement |

## Log formats supported

1. **Auth log** (one event per line):
   `2026-12-30T10:15:00Z 203.0.113.10 alice FAILED`
   (`SUCCESS` / `FAILED`, ISO-8601 UTC timestamp, IP, username)
2. **Apache/Nginx combined-style access log** lines are parsed for IP,
   timestamp, method, path, and status code; HTTP 401/403 responses are
   treated as failed-authentication signals.

Malformed lines are skipped and counted, never silently treated as events.

## Usage

```bash
# 1. Generate synthetic sample data (clearly fake, documentation IPs)
python -m src.generate_sample_logs --output data/sample_auth.log

# 2. Analyse a log file and write a Markdown incident report
python -m src.cli data/sample_auth.log --report report.md

# Options
python -m src.cli data/sample_auth.log \
  --brute-force-threshold 5 --window-minutes 10 --report report.md --json report.json
```

## Project structure

```
src/
  parser.py               # auth + web log parsing into typed events
  detector.py             # brute force / stuffing / spike / success-after-failure rules
  report.py               # Markdown + JSON incident report rendering
  generate_sample_logs.py # seeded synthetic log generator (fake data only)
  cli.py                  # command-line entry point
tests/
  test_detector.py        # unit tests for every detection rule
data/
  sample_auth.log         # synthetic sample (regenerable, see above)
```

## Tests

```bash
python -m pytest tests/        # or: python -m unittest discover tests
```

## Limitations / what I would add next

- Rule-based thresholds only — no ML anomaly detection or threat-intel feeds.
- No GeoIP, ASN, or user-agent reputation lookups.
- Single-file, offline analysis; a real SOC would stream into a SIEM
  (e.g. Wazuh / Elastic) with alerting and case management.
- Timestamps are assumed UTC ISO-8601 for auth logs.

## Author

Usman Ishaq — BS Computer Science, COMSATS Abbottabad (CGPA 3.93/4.00).
Interested in junior SOC analyst and AI/security roles.
LinkedIn: https://www.linkedin.com/in/usman-ishaq-43179b255/
