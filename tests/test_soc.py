import json
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
import main
from src.web import app


class SocTests(unittest.TestCase):
    def test_failed_login_detection(self):
        events = [
            {"timestamp": f"2026-12-28T12:0{i}:00Z", "event": "authentication_failed", "user": "alice", "source_ip": "198.51.100.23"}
            for i in range(5)
        ]
        incidents = main.detect_failed_logins(events)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["rule"], "SOC-BRUTE-001")

    def test_powershell_detection(self):
        events = [{"timestamp": "2026-12-28T12:31:00Z", "event": "process_start", "host": "ws-04", "command": "powershell.exe -EncodedCommand AAA"}]
        incidents = main.detect_powershell(events)
        self.assertEqual(incidents[0]["severity"], "critical")

    def test_load_jsonl(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(json.dumps({"timestamp": "2026-12-28T12:00:00Z", "event": "test"}) + "\n", encoding="utf-8")
            events = main.load_events(path)
            self.assertEqual(len(events), 1)

    def test_dashboard_and_upload_analysis(self):
        client = app.test_client()
        response = client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Incident overview", response.data)
        upload = io.BytesIO(
            b'{"timestamp":"2026-12-28T12:00:00Z","event":"authentication_failed","user":"test"}\n'
            b'{"timestamp":"2026-12-28T12:01:00Z","event":"authentication_failed","user":"test"}\n'
            b'{"timestamp":"2026-12-28T12:02:00Z","event":"authentication_failed","user":"test"}\n'
            b'{"timestamp":"2026-12-28T12:03:00Z","event":"authentication_failed","user":"test"}\n'
            b'{"timestamp":"2026-12-28T12:04:00Z","event":"authentication_failed","user":"test"}\n'
        )
        response = client.post(
            "/analyze",
            data={"events": (upload, "events.jsonl")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Failed-login burst for test", response.data)

    def test_csv_export_and_invalid_upload(self):
        client = app.test_client()
        data = b"timestamp,event,user\n2026-12-28T12:00:00Z,privilege_changed,admin\n"
        response = client.post(
            "/export",
            data={"events": (io.BytesIO(data), "events.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SOC-PRIV-001", response.data)
        response = client.post(
            "/analyze",
            data={"events": (io.BytesIO(b"not-json"), "events.jsonl")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
