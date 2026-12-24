#!/usr/bin/env python3
"""Invitation-by-approval beta. Public keys only; admin actions are local CLI."""
from __future__ import annotations
import argparse
from collections import deque
import hashlib
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import threading
import time
from urllib.parse import parse_qs
import vpnctl

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 public_key TEXT NOT NULL,
 token_hash TEXT NOT NULL UNIQUE,
 status TEXT NOT NULL CHECK (status IN ('pending','approved','active','revoking','revoked','rejected')),
 created INTEGER NOT NULL,
 config TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_key ON requests(public_key)
 WHERE status IN ('pending','approved','active','revoking');
"""
MAX_PENDING = 50
MAX_ACTIVE = 10
PENDING_TTL = 24 * 3600

def connect(db: Path) -> sqlite3.Connection:
    # A private owner directory or dedicated shared group directory (2770).
    db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = db.parent.lstat()
    if db.parent.is_symlink() or not db.parent.is_dir() or info.st_mode & 0o007:
        raise ValueError("database directory must not allow access by other users")
    if db.is_symlink():
        raise ValueError("database symlinks are not accepted")
    conn = sqlite3.connect(db, timeout=10)
    if db.stat().st_uid == os.geteuid():
        os.chmod(db, 0o660 if info.st_mode & 0o070 else 0o600)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn

def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def register(db: Path, name: str, public_key: str) -> str:
    name, public_key = vpnctl.valid_name(name), vpnctl.key(public_key)
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with connect(db) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM requests WHERE status = 'pending' AND created < ?", (now - PENDING_TTL,))
        pending = conn.execute("SELECT COUNT(*) FROM requests WHERE status='pending'").fetchone()[0]
        if pending >= MAX_PENDING:
            raise ValueError("request queue is full; please try later")
        try:
            conn.execute("INSERT INTO requests(name,public_key,token_hash,status,created) VALUES (?,?,?,'pending',?)",
                         (name, public_key, digest(token), now))
        except sqlite3.IntegrityError as exc:
            raise ValueError("this public key already has a request") from exc
    return token

def check_status(db: Path, token: str) -> tuple[str, str | None]:
    if not isinstance(token, str) or len(token) != 43:
        return "not found", None
    with connect(db) as conn:
        row = conn.execute("SELECT * FROM requests WHERE token_hash=?", (digest(token),)).fetchone()
        if not row:
            return "not found", None
        if row["status"] == "pending" and row["created"] < time.time() - PENDING_TTL:
            return "expired", None
        return row["status"], row["config"] if row["status"] == "active" else None

def peer_name(row: sqlite3.Row) -> str:
    return f"beta-{row['id']}"

def admin(db: Path, state: Path, request_id: int, action: str, confirmed: bool = False) -> str:
    with connect(db) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if not row:
            raise ValueError("unknown request")
        status = row["status"]
        if action == "approve":
            if status != "pending" or row["created"] < time.time() - PENDING_TTL:
                raise ValueError("request not pending or expired")
            count = conn.execute("SELECT COUNT(*) FROM requests WHERE status IN ('approved','active','revoking')").fetchone()[0]
            if count >= MAX_ACTIVE:
                raise ValueError("beta capacity reached")
            # Deterministic name makes interrupted provisioning recoverable.
            existing = next((p for p in vpnctl.load(state)["peers"] if p["name"] == peer_name(row)), None)
            if existing and existing["public_key"] != row["public_key"]:
                raise ValueError("peer name conflicts with a different key")
            if not existing:
                vpnctl.add(state, peer_name(row), row["public_key"])
            new_status = "approved"
        elif action == "activate":
            if status != "approved" or not confirmed:
                raise ValueError("requires approved request and --confirm-live-sync")
            if not any(p["name"] == peer_name(row) and p["public_key"] == row["public_key"] for p in vpnctl.load(state)["peers"]):
                raise ValueError("peer not present in local state")
            new_status = "active"
        elif action == "revoke":
            if status not in ("approved", "active", "pending"):
                raise ValueError("request cannot be revoked")
            # Pending may have been written to vpnctl state before an interrupted approval commit.
            peer = next((p for p in vpnctl.load(state)["peers"] if p["name"] == peer_name(row)), None)
            if peer:
                if peer["public_key"] != row["public_key"]:
                    raise ValueError("peer mismatch")
                vpnctl.revoke(state, peer_name(row))
            new_status = "revoking"
        elif action == "finish-revoke":
            if status != "revoking" or not confirmed:
                raise ValueError("requires revoking status and --confirm-live-sync")
            if any(p["name"] == peer_name(row) for p in vpnctl.load(state)["peers"]):
                raise ValueError("peer still in local state")
            new_status = "revoked"
        elif action == "reject":
            if status != "pending":
                raise ValueError("only pending requests can be rejected")
            if any(p["name"] == peer_name(row) for p in vpnctl.load(state)["peers"]):
                raise ValueError("peer exists; revoke instead")
            new_status = "rejected"
        else:
            raise ValueError("unknown action")
        config = vpnctl.client_template(vpnctl.load(state), peer_name(row)) if new_status == "active" else None
        conn.execute("UPDATE requests SET status=?, config=? WHERE id=?", (new_status, config, request_id))
    return new_status

class Limiter:
    def __init__(self, per_ip: int = 3, global_limit: int = 60, window: int = 60):
        self.per_ip, self.global_limit, self.window = per_ip, global_limit, window
        self.buckets: dict[str, deque] = {}
        self.total: deque = deque()
        self.lock = threading.Lock()
    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        with self.lock:
            for k, times in list(self.buckets.items()):
                while times and times[0] <= now - self.window:
                    times.popleft()
                if not times:
                    self.buckets.pop(k)
            while self.total and self.total[0] <= now - self.window:
                self.total.popleft()
            times = self.buckets.get(ip)
            if len(self.total) >= self.global_limit or (times and len(times) >= self.per_ip):
                return False
            self.buckets.setdefault(ip, deque()).append(now)
            self.total.append(now)
            return True

HOME = """<h1>TaqVPN <span>Beta</span></h1>
<p>Request a free VPN profile. Access is limited to approved devices; one public WireGuard key per device.</p>
<p>Open the official WireGuard app, create an empty tunnel and copy <strong>only the public key</strong>. Keep the private key on your device.</p>
<form method="post" action="/register">
<label>Device label <input name="name" required maxlength="40" pattern="[A-Za-z0-9_-]+"></label>
<label>WireGuard public key <input name="public_key" required maxlength="44" autocomplete="off"></label>
<button>Request access</button></form>
<hr><h2>Check your request</h2>
<form method="post" action="/status"><label>Private request token <input name="token" required maxlength="43" autocomplete="off" type="password"></label><button>Check status</button></form>
<p>Never share your private WireGuard key or request token. Pending requests expire in 24 hours.</p>"""
STYLE = """body{background:#101827;color:#e9eef8;font:17px system-ui,sans-serif;max-width:600px;margin:40px auto;padding:24px}
h1{font-size:42px}h1 span{font-size:16px;color:#7bd9b8}label{display:block;margin:15px 0}
input,button{box-sizing:border-box;width:100%;padding:12px;border-radius:10px;font:inherit}input{background:#182638;color:white;border:1px solid #6c7f99}
button{background:#7bd9b8;color:#10241e;border:0;font-weight:bold}a{color:#7bd9b8}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#182638;padding:16px}hr{border:0;border-top:1px solid #324155;margin:28px 0}"""

def handler_for(db: Path, proxy: bool):
    limiter = Limiter()
    class Handler(BaseHTTPRequestHandler):
        server_version = "TaqVPN"
        sys_version = ""
        def setup(self):
            super().setup()
            self.connection.settimeout(10)
        def log_message(self, fmt, *args):
            # No request/IP logging in the app; reverse proxy logs separately.
            pass
        def respond(self, body: str, status: int = 200):
            content = ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>TaqVPN beta</title><style>"
                       + STYLE + "</style><main>" + body + "</main></html>").encode()
            self.send_response(status)
            for k, v in {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Length": str(len(content)),
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            }.items(): self.send_header(k,v)
            self.end_headers()
            self.wfile.write(content)
        def do_GET(self):
            if self.path == "/":
                self.respond(HOME)
            elif self.path == "/health":
                self.respond("<p>ok</p>")
            else: self.respond("<p>Not found.</p>",404)
        def do_POST(self):
            ip = self.client_address[0]
            if proxy and ip == "127.0.0.1":
                candidate = self.headers.get("X-Real-IP","")
                try: ip = str(ipaddress.ip_address(candidate))
                except ValueError: pass
            if not limiter.allow(ip):
                self.respond("<p>Too many requests. Try again in one minute.</p>",429); return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 4096 or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                    raise ValueError("bad request size or format")
                form = parse_qs(self.rfile.read(size).decode("utf-8"), max_num_fields=4, strict_parsing=True)
                def one(k):
                    values = form.get(k, [])
                    if len(values) != 1: raise ValueError("missing or repeated field")
                    return values[0]
                if self.path == "/register":
                    token = register(db,one("name"),one("public_key"))
                    self.respond("<h2>Request received</h2><p>Save this private token. It is shown only once.</p><pre>"
                                 + escape(token) + "</pre><p>Await admin approval.</p><a href='/'>Back</a>",201)
                elif self.path == "/status":
                    status, config = check_status(db,one("token"))
                    body = "<h2>Status: " + escape(status) + "</h2>"
                    if config: body += "<p>Copy profile fields into the official WireGuard app; keep its existing private key.</p><pre>" + escape(config) + "</pre>"
                    self.respond(body+"<a href='/'>Back</a>",404 if status == "not found" else 200)
                else: self.respond("<p>Not found.</p>",404)
            except (ValueError, UnicodeError) as exc:
                self.respond("<p>"+escape(str(exc))+"</p><a href='/'>Back</a>",400)
            except (OSError, sqlite3.Error):
                self.respond("<p>Temporarily unavailable. Try later.</p>",503)
    return Handler

def main() -> int:
    os.umask(0o007)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state",type=Path,default=Path.home()/".local/share/taqvpn")
    parser.add_argument("--db",type=Path, default=Path.home()/".local/share/taqvpn/beta.db")
    sub=parser.add_subparsers(dest="cmd",required=True)
    p=sub.add_parser("serve")
    p.add_argument("--port",type=int,default=8080)
    p.add_argument("--trusted-local-proxy",action="store_true")
    sub.add_parser("list")
    for action in ("approve","activate","revoke","finish-revoke","reject"):
        p=sub.add_parser(action);p.add_argument("id",type=int)
        p.add_argument("--confirm-live-sync",action="store_true")
    args=parser.parse_args()
    try:
        if args.cmd=="serve":
            with connect(args.db): pass
            server=ThreadingHTTPServer(("127.0.0.1", args.port),handler_for(args.db,args.trusted_local_proxy))
            print(f"Local portal: http://127.0.0.1:{args.port}/",flush=True)
            try: server.serve_forever()
            except KeyboardInterrupt: server.server_close()
        elif args.cmd=="list":
            with connect(args.db) as conn:
                for row in conn.execute("SELECT id,name,status,public_key FROM requests ORDER BY id"):
                    print(row["id"], row["name"], row["status"], row["public_key"])
        else:
            print("Request status:",admin(args.db,args.state,args.id,args.cmd,args.confirm_live_sync))
        return 0
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"Error: {exc}",file=sys.stderr); return 1

if __name__=="__main__":
    sys.exit(main())
