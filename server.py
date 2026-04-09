#!/usr/bin/env python3
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "db" / "tennispro.db"
SCHEMA_PATH = ROOT / "db" / "schema.sql"
SESSION_COOKIE = "tennispro_session"
SESSION_TTL_HOURS = 24 * 14


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with get_db() as conn:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        conn.commit()


def now_utc():
    return dt.datetime.now(dt.timezone.utc)


def to_iso(ts: dt.datetime):
    return ts.replace(microsecond=0).isoformat()


def parse_iso(ts: str):
    return dt.datetime.fromisoformat(ts)


def hash_password(password: str):
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310000)
    return f"pbkdf2_sha256$310000${salt.hex()}${derived.hex()}"


def verify_password(password: str, password_hash: str):
    algo, rounds, salt_hex, digest_hex = password_hash.split("$", 3)
    if algo != "pbkdf2_sha256":
        return False
    rounds_i = int(rounds)
    salt = bytes.fromhex(salt_hex)
    expected = bytes.fromhex(digest_hex)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds_i)
    return hmac.compare_digest(actual, expected)


class TennisHandler(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _send_json(self, payload, status=HTTPStatus.OK, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(data.decode("utf-8"))
        except json.JSONDecodeError:
            return None

    def _session_token(self):
        raw = self.headers.get("Cookie", "")
        cookies = SimpleCookie()
        cookies.load(raw)
        if SESSION_COOKIE in cookies:
            return cookies[SESSION_COOKIE].value
        return None

    def _current_user(self):
        token = self._session_token()
        if not token:
            return None
        with get_db() as conn:
            row = conn.execute(
                """
                SELECT u.id, u.username, u.display_name, s.expires_at, s.token
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token = ?
                """,
                (token,),
            ).fetchone()
            if not row:
                return None
            if parse_iso(row["expires_at"]) < now_utc():
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                conn.commit()
                return None
            return {"id": row["id"], "username": row["username"], "displayName": row["display_name"]}

    def _set_session_cookie(self, token: str):
        return f"{SESSION_COOKIE}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={SESSION_TTL_HOURS*3600}"

    def _clear_session_cookie(self):
        return f"{SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"

    def _create_session(self, user_id: int):
        token = secrets.token_urlsafe(32)
        expires_at = to_iso(now_utc() + dt.timedelta(hours=SESSION_TTL_HOURS))
        with get_db() as conn:
            conn.execute("INSERT INTO sessions(token, user_id, expires_at) VALUES(?,?,?)", (token, user_id, expires_at))
            conn.commit()
        return token

    def _delete_session(self):
        token = self._session_token()
        if not token:
            return
        with get_db() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()

    def _handle_register(self):
        body = self._read_json()
        if body is None:
            return self._send_json({"error": "JSON invalide."}, HTTPStatus.BAD_REQUEST)
        username = (body.get("username") or "").strip().lower()
        display_name = (body.get("displayName") or "").strip()
        password = body.get("password") or ""
        if len(username) < 3 or len(password) < 8 or len(display_name) < 2:
            return self._send_json(
                {"error": "username>=3, mot de passe>=8, nom affiché>=2 requis."},
                HTTPStatus.BAD_REQUEST,
            )
        password_hash = hash_password(password)
        try:
            with get_db() as conn:
                cur = conn.execute(
                    "INSERT INTO users(username, display_name, password_hash) VALUES(?,?,?)",
                    (username, display_name, password_hash),
                )
                user_id = cur.lastrowid
                conn.commit()
        except sqlite3.IntegrityError:
            return self._send_json({"error": "Nom d'utilisateur déjà pris."}, HTTPStatus.CONFLICT)

        token = self._create_session(user_id)
        return self._send_json(
            {"ok": True, "user": {"id": user_id, "username": username, "displayName": display_name}},
            HTTPStatus.CREATED,
            {"Set-Cookie": self._set_session_cookie(token)},
        )

    def _handle_login(self):
        body = self._read_json()
        if body is None:
            return self._send_json({"error": "JSON invalide."}, HTTPStatus.BAD_REQUEST)
        username = (body.get("username") or "").strip().lower()
        password = body.get("password") or ""
        with get_db() as conn:
            row = conn.execute(
                "SELECT id, username, display_name, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            return self._send_json({"error": "Identifiants invalides."}, HTTPStatus.UNAUTHORIZED)
        token = self._create_session(row["id"])
        return self._send_json(
            {
                "ok": True,
                "user": {"id": row["id"], "username": row["username"], "displayName": row["display_name"]},
            },
            HTTPStatus.OK,
            {"Set-Cookie": self._set_session_cookie(token)},
        )

    def _handle_logout(self):
        self._delete_session()
        return self._send_json({"ok": True}, HTTPStatus.OK, {"Set-Cookie": self._clear_session_cookie()})

    def _handle_delete_account(self):
        user = self._current_user()
        if not user:
            return self._send_json({"error": "Non authentifié."}, HTTPStatus.UNAUTHORIZED)
        body = self._read_json()
        if body is None:
            return self._send_json({"error": "JSON invalide."}, HTTPStatus.BAD_REQUEST)
        password = body.get("password") or ""
        if not password:
            return self._send_json({"error": "Mot de passe requis."}, HTTPStatus.BAD_REQUEST)
        with get_db() as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE id = ?",
                (user["id"],),
            ).fetchone()
            if not row or not verify_password(password, row["password_hash"]):
                return self._send_json({"error": "Mot de passe incorrect."}, HTTPStatus.UNAUTHORIZED)
            # FK cascade deletes sessions and matches.
            conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))
            conn.commit()
        return self._send_json({"ok": True}, HTTPStatus.OK, {"Set-Cookie": self._clear_session_cookie()})

    def _handle_me(self):
        user = self._current_user()
        return self._send_json({"user": user}, HTTPStatus.OK)

    def _handle_list_matches(self):
        user = self._current_user()
        if not user:
            return self._send_json({"error": "Non authentifié."}, HTTPStatus.UNAUTHORIZED)
        with get_db() as conn:
            rows = conn.execute(
                """
                SELECT id, player1_name, player2_name, winner_name, sets_json, final_games, created_at
                FROM matches
                WHERE user_id = ?
                ORDER BY created_at DESC
                LIMIT 50
                """,
                (user["id"],),
            ).fetchall()
        matches = []
        for r in rows:
            matches.append(
                {
                    "id": r["id"],
                    "player1Name": r["player1_name"],
                    "player2Name": r["player2_name"],
                    "winnerName": r["winner_name"],
                    "sets": json.loads(r["sets_json"]),
                    "finalGames": r["final_games"],
                    "createdAt": r["created_at"],
                }
            )
        return self._send_json({"matches": matches}, HTTPStatus.OK)

    def _handle_create_match(self):
        user = self._current_user()
        if not user:
            return self._send_json({"error": "Non authentifié."}, HTTPStatus.UNAUTHORIZED)
        body = self._read_json()
        if body is None:
            return self._send_json({"error": "JSON invalide."}, HTTPStatus.BAD_REQUEST)

        p1 = (body.get("player1Name") or "").strip()
        p2 = (body.get("player2Name") or "").strip()
        winner = (body.get("winnerName") or "").strip()
        sets = body.get("sets")
        final_games = (body.get("finalGames") or "").strip()
        if not p1 or not p2 or not winner or not isinstance(sets, list) or not final_games:
            return self._send_json({"error": "Données de match incomplètes."}, HTTPStatus.BAD_REQUEST)

        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO matches(user_id, player1_name, player2_name, winner_name, sets_json, final_games)
                VALUES(?,?,?,?,?,?)
                """,
                (user["id"], p1, p2, winner, json.dumps(sets), final_games),
            )
            conn.commit()
        return self._send_json({"ok": True}, HTTPStatus.CREATED)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/auth/me":
            return self._handle_me()
        if path == "/api/matches":
            return self._handle_list_matches()
        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/auth/register":
            return self._handle_register()
        if path == "/api/auth/login":
            return self._handle_login()
        if path == "/api/auth/logout":
            return self._handle_logout()
        if path == "/api/auth/delete-account":
            return self._handle_delete_account()
        if path == "/api/matches":
            return self._handle_create_match()
        return self._send_json({"error": "Route introuvable."}, HTTPStatus.NOT_FOUND)

    def translate_path(self, path):
        # Serve static files from project root.
        rel = path.split("?", 1)[0].split("#", 1)[0]
        rel = rel.lstrip("/")
        target = ROOT / rel if rel else ROOT / "index.html"
        if target.is_dir():
            return str(target / "index.html")
        return str(target)


def run():
    ensure_db()
    host = "127.0.0.1"
    port = 8000
    server = ThreadingHTTPServer((host, port), TennisHandler)
    print(f"TennisPro backend lancé sur http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    run()

