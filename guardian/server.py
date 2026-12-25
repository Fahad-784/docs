#!/usr/bin/env python3
"""Loopback-only development API for the Guardian macOS agent."""
import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


DB_PATH = os.environ.get("GUARDIAN_DB", "/tmp/guardian-server/guardian.db")
DEV_AGENT = os.environ.get("GUARDIAN_DEV_AGENT_ID")
DEV_TOKEN = os.environ.get("GUARDIAN_DEV_TOKEN")
DEV_PORT = int(os.environ.get("GUARDIAN_DEV_PORT", "5000"))
if not DEV_AGENT or not DEV_TOKEN:
    raise RuntimeError("Run scripts/run-server-dev.sh to load dev settings from Config.xcconfig")


def connect():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS agents(
          id TEXT PRIMARY KEY, token TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS scan_events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
          scan_id TEXT NOT NULL, ts_epoch REAL NOT NULL, path TEXT NOT NULL,
          kind TEXT NOT NULL, sha256 TEXT NOT NULL, prev_hash TEXT NOT NULL,
          event_hash TEXT NOT NULL, UNIQUE(agent_id, event_hash)
        );
    """)
    db.execute("INSERT OR IGNORE INTO agents(id,token) VALUES (?,?)", (DEV_AGENT, DEV_TOKEN))
    db.commit()
    return db


@contextmanager
def connection():
    db = connect()
    try:
        with db:
            yield db
    finally:
        db.close()


def digest_event(event):
    payload = "{}|{}|{}|{}|{}".format(
        event["prev_hash"], event["ts_epoch"], event["path"], event["kind"], event["sha256"]
    )
    return hashlib.sha256(payload.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    server_version = "GuardianDev/1.0"

    def respond(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authenticated_agent(self):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None, 401
        token = header[7:].strip()
        with connection() as db:
            row = db.execute(
                "SELECT id FROM agents WHERE token=? AND revoked=0", (token,)
            ).fetchone()
        return (row["id"], None) if row else (None, 403)

    def do_POST(self):
        if urlsplit(self.path).path != "/scan":
            return self.respond(404, {"error": "not found"})
        agent_id, failure = self.authenticated_agent()
        if failure:
            return self.respond(failure, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 2_000_000:
                raise ValueError("invalid request size")
            body = json.loads(self.rfile.read(length))
            if (not isinstance(body, dict) or body.get("agent_id") != agent_id
                    or not isinstance(body.get("scan_id"), str) or not body["scan_id"]
                    or not isinstance(body.get("events"), list)):
                raise ValueError("invalid agent_id or events")
            events = body["events"]
            if len(events) > 5000:
                raise ValueError("too many events")
            for event in events:
                if not isinstance(event, dict):
                    raise ValueError("event must be an object")
                for key in ("ts_epoch", "path", "kind", "sha256", "prev_hash", "event_hash"):
                    if key not in event:
                        raise ValueError("missing event field: " + key)
                if (not isinstance(event["ts_epoch"], (int, float))
                        or isinstance(event["ts_epoch"], bool)
                        or not all(isinstance(event[key], str)
                                   for key in ("path", "kind", "sha256", "prev_hash", "event_hash"))):
                    raise ValueError("invalid event fields")
                if not hmac.compare_digest(digest_event(event), event["event_hash"]):
                    raise ValueError("invalid event hash")
            with connection() as db:
                inserted = 0
                scan_id = str(body.get("scan_id", ""))
                latest = db.execute(
                    "SELECT event_hash FROM scan_events WHERE agent_id=? ORDER BY id DESC LIMIT 1",
                    (agent_id,),
                ).fetchone()
                previous = latest["event_hash"] if latest else "0" * 64
                for event in events:
                    exists = db.execute(
                        "SELECT 1 FROM scan_events WHERE agent_id=? AND event_hash=?",
                        (agent_id, event["event_hash"]),
                    ).fetchone()
                    if exists:
                        continue
                    if event["prev_hash"] != previous:
                        raise ValueError("event chain does not continue from stored history")
                    cursor = db.execute("""
                      INSERT OR IGNORE INTO scan_events
                      (agent_id,scan_id,ts_epoch,path,kind,sha256,prev_hash,event_hash)
                      VALUES (?,?,?,?,?,?,?,?)
                    """, (agent_id, scan_id, event["ts_epoch"], event["path"], event["kind"],
                          event["sha256"], event["prev_hash"], event["event_hash"]))
                    inserted += cursor.rowcount
                    previous = event["event_hash"]
            return self.respond(200, {"ok": True, "inserted": inserted,
                                      "skipped": len(events) - inserted})
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as error:
            return self.respond(400, {"error": str(error)})

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path not in ("/events/recent", "/events/verify"):
            return self.respond(404, {"error": "not found"})
        agent_id, failure = self.authenticated_agent()
        if failure:
            return self.respond(failure, {"error": "unauthorized"})
        with connection() as db:
            if path.path == "/events/recent":
                try:
                    limit = int(parse_qs(path.query).get("limit", ["100"])[0])
                except ValueError:
                    return self.respond(400, {"error": "invalid limit"})
                if not 1 <= limit <= 500:
                    return self.respond(400, {"error": "limit must be from 1 to 500"})
                rows = db.execute("""
                  SELECT ts_epoch,path,kind,sha256,prev_hash,event_hash
                  FROM scan_events WHERE agent_id=? ORDER BY id DESC LIMIT ?
                """, (agent_id, limit)).fetchall()
                return self.respond(200, [dict(row) for row in rows])
            rows = db.execute("""
              SELECT ts_epoch,path,kind,sha256,prev_hash,event_hash
              FROM scan_events WHERE agent_id=? ORDER BY id
            """, (agent_id,)).fetchall()
        previous = "0" * 64
        for row in rows:
            event = dict(row)
            if event["prev_hash"] != previous or digest_event(event) != event["event_hash"]:
                return self.respond(200, {"ok": False, "broken_at": event["event_hash"]})
            previous = event["event_hash"]
        return self.respond(200, {"ok": True, "count": len(rows)})

    def log_message(self, _format, *_args):
        return


if __name__ == "__main__":
    connect().close()
    print(f"Guardian dev server listening on http://127.0.0.1:{DEV_PORT}")
    ThreadingHTTPServer(("127.0.0.1", DEV_PORT), Handler).serve_forever()
