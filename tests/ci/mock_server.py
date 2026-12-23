"""Stands in for the InsiEDR server in service_lifecycle.ps1: accepts every batch and logs its id.

usage: python mock_server.py <port> <spool.db of the agent> <log file>

The real server counts the events of a batch after decrypting it. Here the agent's spool gives the count.
"""
import json
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, spool, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keeps the connection open between batches, like the real server

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(404, {})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/v1/ingest/batch":
            return self.reply(404, {})
        batch = self.headers["X-PAYLOAD-ID"]
        db = sqlite3.connect(f"file:{spool}?mode=ro", uri=True)
        events = db.execute("SELECT expected_event_count FROM telemetry_spool WHERE payload_id = ?", (batch,)).fetchone()[0]
        db.close()
        with open(log, "a") as out:
            out.write(batch + "\n")
        self.reply(202, {"ok": True, "batch_id": batch, "status": "durably_accepted",
                         "accepted_events": events, "duplicate": False})


ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
