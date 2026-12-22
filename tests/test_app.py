from __future__ import annotations

import http.client
import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from logwarden.analyst import OllamaModel
from logwarden.cli import main
from logwarden.evaluate import evaluate_detections
from logwarden.privacy import Pseudonymiser
from logwarden.server import LiveLab, make_server
from logwarden.simulate import Simulator
from logwarden.store import Store


@pytest.fixture(scope="module")
def site():
    lab = LiveLab(Store(":memory:"), Pseudonymiser(b"k" * 32), None, online=False)
    lab.refresh_feeds()
    lab.replay(3, 0)
    server = make_server(lab, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()
    lab.store.close()


def call(port, method, path, body=None, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
    reply = connection.getresponse()
    data = reply.read()
    connection.close()
    return reply, data


def test_state_contains_no_raw_identifiers(site):
    reply, data = call(site, "GET", "/api/state")
    assert reply.status == 200
    assert b"example.com" not in data and b"192.0.2." not in data and b"203.0.113." not in data
    state = json.loads(data)
    assert {"LW-001", "LW-002", "LW-003", "LW-004", "LW-006", "LW-007"} <= {
        a["rule_id"] for a in state["alerts"]
    }
    assert state["finished"] and not state["feed"]["live"] and state["exposures"]


def test_static_files_and_security_headers(site):
    for path in ("/", "/app.js", "/style.css"):
        reply, _ = call(site, "GET", path)
        assert reply.status == 200
        assert "default-src 'none'" in reply.headers["Content-Security-Policy"]
    assert call(site, "GET", "/../cli.py")[0].status == 404


def test_foreign_host_and_missing_token_are_refused(site):
    assert call(site, "GET", "/api/state", Host="evil.example")[0].status == 403
    assert call(site, "POST", "/api/decision", b"{}")[0].status == 403


def test_decision_flow(site):
    state = json.loads(call(site, "GET", "/api/state")[1])
    alert, token = state["alerts"][0]["alert_id"], state["token"]

    def post(payload):
        body = json.dumps(payload).encode()
        return call(site, "POST", "/api/decision", body, X_LogWarden_Token=token)[0].status

    assert post({"alert_id": alert, "status": "dismissed", "reason": ""}) == 400
    assert post(["wrong"]) == 400
    assert post({"alert_id": alert, "status": "confirmed", "reason": "checked"}) == 200
    after = json.loads(call(site, "GET", "/api/state")[1])
    assert next(a for a in after["alerts"] if a["alert_id"] == alert)["status"] == "confirmed"


def test_command_line_journey(tmp_path, capsys):
    base = ["--data", str(tmp_path)]
    assert main([*base, "demo"]) == 0
    out = capsys.readouterr().out
    assert "Device-code sign-in" in out and "example.com" not in out
    line = next(x for x in out.splitlines() if "LW-003" in x)
    alert = next(w for w in line.split() if w.startswith("AL-"))

    directory = tmp_path / "staff.txt"
    directory.write_text("\n".join(f"user{i:02d}@example.com" for i in range(25)))
    who = ["--analyst", "sam", "--reason", "incident 12"]
    assert main([*base, "reidentify", alert, "--directory", str(directory), *who]) == 0
    email = capsys.readouterr().out.strip()
    assert email.endswith("@example.com")
    assert main([*base, "rights", "access", email]) == 0
    assert main([*base, "decide", alert, "confirmed", *who]) == 0
    assert main([*base, "rights", "erasure", email]) == 0
    assert main([*base, "purge", "--days", "30"]) == 0
    assert main([*base, "audit-verify"]) == 0
    assert "VALID: 5 entries" in capsys.readouterr().out
    assert main([*base, "decide", "AL-none", "confirmed", *who]) == 2


def test_ingest_and_other_commands(tmp_path, capsys):
    log = tmp_path / "log.jsonl"
    items = Simulator(9).attack("mfa_fatigue", datetime.now(UTC))
    log.write_text("\n".join(json.dumps(i.event.to_dict()) for i in items))
    base = ["--data", str(tmp_path)]
    assert main([*base, "ingest", str(log)]) == 0
    assert "MFA push fatigue" in capsys.readouterr().out
    assert main([*base, "kev", "--offline", "--limit", "3"]) == 0
    assert "OFFLINE SNAPSHOT" in capsys.readouterr().out
    assert main([*base, "red-team"]) == 0
    assert main([*base, "breach", "--aware-at", "2026-01-01T00:00+00:00", "--risk", "high"]) == 0
    assert "OVERDUE" in capsys.readouterr().out
    log.write_text('{"bad": 1}')
    assert main([*base, "ingest", str(log)]) == 2


def test_local_model_protocol():
    seen = {}

    class FakeOllama(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.update(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            body = json.dumps({"message": {"content": "{}"}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), FakeOllama)
    threading.Thread(target=server.handle_request, daemon=True).start()
    model = OllamaModel("tiny", f"http://127.0.0.1:{server.server_port}")
    assert model.complete("sys", "user") == "{}"
    assert seen["model"] == "tiny" and seen["messages"][0]["content"] == "sys"
    server.server_close()


def test_rules_catch_every_scenario_on_unseen_days():
    result = evaluate_detections(range(300, 302))
    assert set(result["rules_caught"].values()) == {2}
