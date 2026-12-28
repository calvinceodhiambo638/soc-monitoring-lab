import argparse
import csv
import io
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse_time(value):
    if not isinstance(value, str):
        raise ValueError("Each event must have a string timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid event timestamp: {value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_events(content, file_format):
    events = []
    if file_format == ".jsonl":
        for number, line in enumerate(content.splitlines(), 1):
            if line.strip():
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError(f"Event on line {number} must be a JSON object")
                event["_line"] = number
                events.append(event)
    elif file_format == ".csv":
        events = list(csv.DictReader(io.StringIO(content, newline="")))
    else:
        raise ValueError("Input must be a .jsonl or .csv file")
    if not events:
        raise ValueError("No events found")
    for event in events:
        if not isinstance(event, dict) or "timestamp" not in event:
            raise ValueError("Every event must include a timestamp field")
        parse_time(event["timestamp"])
    return sorted(events, key=lambda event: parse_time(event["timestamp"]))


def load_events(path):
    source = Path(path)
    return parse_events(source.read_text(encoding="utf-8"), source.suffix.lower())


def create_incident(rule, severity, events, title, description, mitre):
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "description": description,
        "mitre": mitre,
        "event_count": len(events),
        "first_seen": events[0]["timestamp"],
        "last_seen": events[-1]["timestamp"],
        "users": sorted({str(event.get("user", "")) for event in events if event.get("user")}),
        "ips": sorted({str(event.get("source_ip", "")) for event in events if event.get("source_ip")}),
    }


def detect_failed_logins(events, threshold=5, window_minutes=10):
    incidents = []
    failed = [event for event in events if event.get("event") == "authentication_failed"]
    by_user = defaultdict(list)
    for event in failed:
        by_user[str(event.get("user", "unknown"))].append(event)
    for user, items in by_user.items():
        for start in range(len(items)):
            window = []
            for event in items[start:]:
                if parse_time(event["timestamp"]) - parse_time(items[start]["timestamp"]) <= timedelta(minutes=window_minutes):
                    window.append(event)
            if len(window) >= threshold:
                ips = sorted({str(event.get("source_ip", "")) for event in window})
                incidents.append(create_incident(
                    "SOC-BRUTE-001",
                    "high",
                    window,
                    f"Failed-login burst for {user}",
                    f"{len(window)} failed authentications in {window_minutes} minutes from {', '.join(ips)}.",
                    "T1110 - Brute Force",
                ))
                break
    return incidents


def detect_privileged_activity(events):
    incidents = []
    suspicious = [event for event in events if event.get("event") in ("privilege_changed", "admin_login")]
    for event in suspicious:
        incidents.append(create_incident(
            "SOC-PRIV-001",
            "medium",
            [event],
            f"Privileged account activity: {event.get('user', 'unknown')}",
            f"Privilege or administrative activity detected on {event.get('host', 'unknown host')}.",
            "T1078 - Valid Accounts",
        ))
    return incidents


def detect_powershell(events):
    incidents = []
    for event in events:
        text = str(event.get("command", "")).lower()
        if event.get("event") == "process_start" and any(term in text for term in ("encodedcommand", "downloadstring", "invoke-expression", "-enc")):
            incidents.append(create_incident(
                "SOC-EXEC-001",
                "critical",
                [event],
                f"Suspicious PowerShell on {event.get('host', 'unknown host')}",
                "Encoded or network-capable PowerShell activity detected.",
                "T1059.001 - PowerShell",
            ))
    return incidents


def detect_impossible_travel(events, minutes=60):
    incidents = []
    locations = defaultdict(list)
    for event in events:
        if event.get("event") == "authentication_success" and event.get("country"):
            locations[str(event.get("user", "unknown"))].append(event)
    for user, items in locations.items():
        for previous, current in zip(items, items[1:]):
            if previous["country"] != current["country"]:
                if parse_time(current["timestamp"]) - parse_time(previous["timestamp"]) <= timedelta(minutes=minutes):
                    incidents.append(create_incident(
                        "SOC-TRAVEL-001",
                        "high",
                        [previous, current],
                        f"Impossible travel for {user}",
                        f"Successful sign-ins changed country from {previous['country']} to {current['country']} within {minutes} minutes.",
                        "T1078 - Valid Accounts",
                    ))
    return incidents


def run_detections(events):
    incidents = (
        detect_failed_logins(events)
        + detect_privileged_activity(events)
        + detect_powershell(events)
        + detect_impossible_travel(events)
    )
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(incidents, key=lambda item: (severity_rank[item["severity"]], item["first_seen"]))


def print_dashboard(events, incidents):
    print("\nSOC INCIDENT DASHBOARD")
    print("=" * 64)
    print(f"Events analyzed: {len(events)}")
    counts = Counter(item["severity"] for item in incidents)
    print("Incidents: " + ", ".join(f"{severity}={counts[severity]}" for severity in ("critical", "high", "medium", "low")))
    print()
    if not incidents:
        print("No incidents detected.")
        return
    for incident in incidents:
        print(f"[{incident['severity'].upper()}] {incident['title']}")
        print(f"  Rule: {incident['rule']} | MITRE: {incident['mitre']}")
        print(f"  Window: {incident['first_seen']} -> {incident['last_seen']}")
        print(f"  Evidence: {incident['description']}")
        print()


def write_markdown(path, events, incidents):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# SOC Incident Report", "", f"- Events analyzed: **{len(events)}**", f"- Incidents detected: **{len(incidents)}**", ""]
    for incident in incidents:
        lines.extend([
            f"## [{incident['severity'].upper()}] {incident['title']}",
            "",
            f"- **Rule:** `{incident['rule']}`",
            f"- **MITRE ATT&CK:** {incident['mitre']}",
            f"- **Time:** {incident['first_seen']} to {incident['last_seen']}",
            f"- **Evidence:** {incident['description']}",
            f"- **Users:** {', '.join(incident['users']) or 'N/A'}",
            f"- **Source IPs:** {', '.join(incident['ips']) or 'N/A'}",
            "",
        ])
    target.write_text("\n".join(lines), encoding="utf-8")


def write_csv(path, incidents):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fields = ["severity", "rule", "title", "first_seen", "last_seen", "event_count", "mitre", "description"]
    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows({key: incident[key] for key in fields} for incident in incidents)


def main():
    parser = argparse.ArgumentParser(description="SOC monitoring lab")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("analyze", "dashboard"):
        command = sub.add_parser(name)
        command.add_argument("input")
    analyze = sub.choices["analyze"]
    analyze.add_argument("--report", metavar="PATH")
    analyze.add_argument("--csv", metavar="PATH")
    args = parser.parse_args()

    try:
        events = load_events(args.input)
        incidents = run_detections(events)
        print_dashboard(events, incidents)
        if args.command == "analyze":
            if args.report:
                write_markdown(args.report, events, incidents)
                print(f"Markdown report saved to {args.report}")
            if args.csv:
                write_csv(args.csv, incidents)
                print("CSV report saved to " + args.csv)
    except (ValueError, json.JSONDecodeError, KeyError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
