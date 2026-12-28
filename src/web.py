import csv
import io
from collections import Counter
from pathlib import Path

from flask import Flask, Response, render_template, request, url_for

from src.main import load_events, parse_events, run_detections


app = Flask(__name__, template_folder=str(Path(__file__).resolve().parents[1] / "templates"))
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
SAMPLE_PATH = Path(__file__).resolve().parents[1] / "sample" / "events.jsonl"


def build_view(events, source_name):
    incidents = run_detections(events)
    counts = Counter(item["severity"] for item in incidents)
    return {
        "events": events,
        "incidents": incidents,
        "source_name": source_name,
        "counts": counts,
    }


def render_sample(error=None, status=200):
    return render_template(
        "dashboard.html",
        **build_view(load_events(SAMPLE_PATH), "Bundled sample"),
        error=error,
    ), status


@app.get("/")
def dashboard():
    return render_sample()


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.post("/analyze")
def analyze():
    uploaded = request.files.get("events")
    if not uploaded or not uploaded.filename:
        return render_sample("Choose a JSONL or CSV event file to analyze.", 400)
    extension = Path(uploaded.filename).suffix.lower()
    if extension not in (".jsonl", ".csv"):
        return render_sample("Only .jsonl and .csv event files are supported.", 400)

    try:
        content = uploaded.stream.read(app.config["MAX_CONTENT_LENGTH"] + 1)
        if len(content) > app.config["MAX_CONTENT_LENGTH"]:
            return render_sample("The event file exceeds the 2 MB upload limit.", 413)
        events = parse_events(content.decode("utf-8-sig"), extension)
    except (UnicodeDecodeError, ValueError, OSError) as exc:
        return render_sample(f"Could not analyze the upload: {exc}", 400)
    return render_template("dashboard.html", **build_view(events, uploaded.filename))


@app.post("/export")
def export():
    uploaded = request.files.get("events")
    if not uploaded or not uploaded.filename:
        return Response("Choose a JSONL or CSV event file.", status=400, mimetype="text/plain")
    extension = Path(uploaded.filename).suffix.lower()
    if extension not in (".jsonl", ".csv"):
        return Response("Only .jsonl and .csv files are supported.", status=400, mimetype="text/plain")
    try:
        content = uploaded.stream.read(app.config["MAX_CONTENT_LENGTH"] + 1)
        if len(content) > app.config["MAX_CONTENT_LENGTH"]:
            return Response("The event file exceeds the 2 MB upload limit.", status=413, mimetype="text/plain")
        events = parse_events(content.decode("utf-8-sig"), extension)
    except (UnicodeDecodeError, ValueError, OSError) as exc:
        return Response(f"Could not analyze the upload: {exc}", status=400, mimetype="text/plain")
    incidents = run_detections(events)
    output = io.StringIO(newline="")
    fields = ["severity", "rule", "title", "first_seen", "last_seen", "event_count", "mitre", "description"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows({key: incident[key] for key in fields} for incident in incidents)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="soc-incidents.csv"'},
    )


@app.errorhandler(413)
def request_too_large(_error):
    return render_sample("The event file exceeds the 2 MB upload limit.", 413)
