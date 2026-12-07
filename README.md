# SentinelGuard 🔐

**SentinelGuard** is an intermediate-level Python cybersecurity project that analyzes authentication logs and flags patterns that may indicate account abuse. It is designed as a small, explainable blue-team/SOC utility that runs locally and does not scan networks, contact IP addresses, or attempt logins.

## Features

- Reads authentication events from CSV and JSON Lines (`.jsonl`) files.
- Detects repeated failed logins from one source IP within a configurable time window.
- Flags successful logins during configurable off-hours (UTC).
- Reports account-lock events.
- Assigns severity levels and exports structured JSON alerts.
- Includes sample logs and unit tests.
- Uses only Python's standard library: no third-party dependencies.

## Detection rules

| Rule | Trigger | Severity |
|---|---|---|
| `BRUTE_FORCE` | Failed logins from one IP reach the configured threshold inside the time window | HIGH |
| `OFF_HOURS_LOGIN` | Successful login occurs inside the configured UTC off-hours interval | MEDIUM |
| `ACCOUNT_LOCKED` | An account-lock event appears in the log | MEDIUM |

These are heuristic indicators, not proof of compromise. Tune thresholds to the environment and investigate alerts with other evidence.

## Project structure

```text
sentinelguard/
├── sentinelguard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── analyzer.py
│   ├── cli.py
│   └── io_utils.py
├── data/
│   └── sample_auth.log.csv
├── reports/
│   └── (generated JSON reports)
├── tests/
│   └── test_analyzer.py
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Requirements

- Python 3.10 or newer
- No external Python packages required

## Run locally

### 1. Clone the repository

```bash
git clone https://github.com/YOUR-USERNAME/sentinelguard.git
cd sentinelguard
```

### 2. (Optional) Create and activate a virtual environment

Windows:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

There are currently no third-party dependencies.

### 4. Analyze the sample data

Run from the repository root:

```bash
python -m sentinelguard data/sample_auth.log.csv
```

Set a custom threshold and output path:

```bash
python -m sentinelguard data/sample_auth.log.csv --threshold 4 --window 15 --output reports/demo.json
```

The program prints a short summary and writes a JSON report.

## Input format

CSV requires these columns:

```csv
timestamp,username,source_ip,event
2026-12-06T09:00:00Z,alex,192.0.2.10,failed_login
2026-12-06T09:12:00Z,alex,192.0.2.10,successful_login
```

JSON Lines example (one JSON object per line):

```json
{"timestamp":"2026-12-06T09:00:00Z","username":"alex","source_ip":"192.0.2.10","event":"failed_login"}
{"timestamp":"2026-12-06T09:12:00Z","username":"alex","source_ip":"192.0.2.10","event":"successful_login"}
```

Supported event values: `failed_login`, `successful_login`, `account_locked`. Timestamps should be ISO 8601. Naive timestamps are interpreted as UTC. IP addresses are validated when provided.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Example report

```json
{
  "alert_count": 1,
  "alerts": [
    {
      "timestamp": "2026-12-06T09:05:00+00:00",
      "severity": "HIGH",
      "rule": "BRUTE_FORCE",
      "source_ip": "192.0.2.10",
      "username": "alice",
      "description": "5 failed logins from this IP within 10 minutes."
    }
  ]
}
```

Exact alert timestamps and counts depend on the input data and configuration.

## Limitations and future improvements

- Detection is rule-based; it does not use machine learning.
- Off-hours are evaluated in UTC; convert timestamps to the environment's timezone before analysis if needed.
- A shared IP (for example, a corporate proxy) can cause multiple users' failures to be grouped together.
- Future extensions could include allowlists, geolocation enrichment from a trusted offline dataset, a dashboard, SIEM forwarding, and configurable YAML rules.

## Responsible use

Use only logs you are authorized to access. Sample IP addresses use documentation ranges and are not intended to identify real systems. SentinelGuard is a defensive analysis tool and does not perform active probing or access attempts.

## License

MIT. See [LICENSE](LICENSE).
