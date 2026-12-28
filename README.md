# SOC Monitoring Lab

A lightweight security operations center (SOC) event analyzer built for learning and local simulation.
The deployment uses Python 3.12.10 to match the locally tested runtime.

Live dashboard: https://nightwatch-soc-demo-0r32.onrender.com

## Features

- JSONL event ingestion
- CSV export
- Detection rules for failed-login bursts, privileged account activity, impossible travel, and suspicious PowerShell
- Severity and MITRE ATT&CK-style metadata
- Markdown incident report generation
- Terminal incident dashboard
- Browser dashboard with event upload and CSV incident export
- GitHub Actions tests and one-click Render Blueprint configuration

## Run locally

```powershell
python -m pip install -r requirements.txt
python src/main.py analyze sample/events.jsonl
python src/main.py analyze sample/events.jsonl --report reports/incidents.md
python src/main.py analyze sample/events.jsonl --csv reports/incidents.csv
python src/main.py dashboard sample/events.jsonl
python -m flask --app src.web run --debug
```

Open http://127.0.0.1:5000. The sample dataset runs on page load. Upload a `.jsonl` or `.csv` file (up to 2 MB) to analyze it, or export detections as CSV.

### Event format

Each JSONL line is a JSON object with an ISO 8601 `timestamp` and `event` field. Optional fields include `user`, `source_ip`, `host`, `country`, and `command`. Supported event names include `authentication_failed`, `authentication_success`, `privilege_changed`, `admin_login`, and `process_start`. CSV input uses the same fields as column headers.

Uploads are parsed in memory and never written to disk or retained by the application. This is an educational public demo, not a production SIEM; do not upload sensitive logs. Alerts are heuristic and require analyst review.

## Deploy on Render

The live SOC dashboard runs on Render's free instance. It may take 50 seconds or more to wake after inactivity. To deploy your own copy, choose **New → Blueprint** in Render, connect the repository, and approve the `render.yaml` service. Render builds the Flask app, exposes `/healthz`, and deploys the sample-backed dashboard. No GitHub or Render secrets are required by the app.

## Test

```powershell
python -m unittest discover -s tests -v
```
