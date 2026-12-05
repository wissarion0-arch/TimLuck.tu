import os
import re
import json
import hmac
import secrets
import sqlite3
from datetime import timedelta
from pathlib import Path
from flask import Flask, send_from_directory, abort, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

OWNER_KEY = os.environ.get("TIMLUCK_OWNER_KEY", "timluck-owner-2026")

app = Flask(__name__, static_folder=str(STATIC_DIR))

# Аккаунты и блокировки хранятся на сервере, а не только в браузере.
DATABASE_PATH = BASE_DIR / "timluck_accounts.sqlite3"
SECRET_KEY_PATH = BASE_DIR / ".timluck_secret_key"


def _get_flask_secret_key() -> str:
    env_key = os.environ.get("TIMLUCK_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    try:
        if SECRET_KEY_PATH.is_file():
            value = SECRET_KEY_PATH.read_text(encoding="utf-8").strip()
            if value:
                return value
        value = secrets.token_hex(32)
        SECRET_KEY_PATH.write_text(value, encoding="utf-8")
        return value
    except OSError:
        # Для постоянной авторизации на хостинге лучше задать TIMLUCK_SECRET_KEY.
        return "timluck-development-session-key-change-me"


app.secret_key = _get_flask_secret_key()
app.permanent_session_lifetime = timedelta(days=30)


def _db_connect():
    conn = sqlite3.connect(DATABASE_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def _init_accounts_db():
    with _db_connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS accounts (
                email TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                account_json TEXT NOT NULL,
                sixty_seven_attempts INTEGER NOT NULL DEFAULT 0,
                sixty_seven_banned_until INTEGER NOT NULL DEFAULT 0,
                sixty_seven_account_banned INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
        """)
        conn.commit()


def _clean_account_data(raw, email):
    raw = raw if isinstance(raw, dict) else {}
    nickname = str(raw.get("nickname") or email.split("@")[0] or "User")[:32]
    username = str(raw.get("username") or "user").strip().lower().lstrip("@")[:24]
    if not re.fullmatch(r"[a-z0-9_]{3,24}", username):
        username = "user_" + str(abs(hash(email)) % 100000).zfill(5)
    friends = raw.get("friends") if isinstance(raw.get("friends"), list) else []
    requests = raw.get("friendRequests") if isinstance(raw.get("friendRequests"), list) else []
    notifications = raw.get("notifications") if isinstance(raw.get("notifications"), list) else []
    avatar = raw.get("avatar") if isinstance(raw.get("avatar"), str) else ""
    banner = raw.get("banner") if isinstance(raw.get("banner"), str) else ""
    return {
        "email": email,
        "nickname": nickname,
        "username": username,
        "friends": friends[:500],
        "friendRequests": requests[-500:],
        "notifications": notifications[-500:],
        "avatar": avatar[:2_000_000],
        "banner": banner[:2_000_000],
    }


def _account_from_row(row, include_private=True):
    data = json.loads(row["account_json"] or "{}")
    data["email"] = row["email"]
    data["sixtySevenAttempts"] = int(row["sixty_seven_attempts"] or 0)
    data["sixtySevenBannedUntil"] = int(row["sixty_seven_banned_until"] or 0)
    data["sixtySevenAccountBanned"] = bool(row["sixty_seven_account_banned"])
    if not include_private:
        data["friendRequests"] = []
        data["notifications"] = []
    return data


def _all_accounts_for_client(current_email=""):
    result = {}
    with _db_connect() as conn:
        rows = conn.execute("SELECT * FROM accounts ORDER BY created_at ASC").fetchall()
    for row in rows:
        email = row["email"]
        result[email] = _account_from_row(row, include_private=(email == current_email))
    return result


_init_accounts_db()

IMG_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}


def find_tank_file() -> Path | None:
    if not STATIC_DIR.exists() or not STATIC_DIR.is_dir():
        return None
    exact = STATIC_DIR / "tank1.png"
    if exact.is_file():
        return exact
    candidates = [
        p for p in STATIC_DIR.iterdir()
        if p.is_file() and p.suffix.lower() in IMG_EXTS
    ]
    if not candidates:
        return None
    preferred = [
        p for p in candidates
        if p.stem.lower().startswith(("tank", "изображение", "watermarked"))
    ]
    return preferred[0] if preferred else candidates[0]


def find_christmas_tree_file() -> Path | None:
    if not STATIC_DIR.exists() or not STATIC_DIR.is_dir():
        return None
    for name in ("christmas_tree.jpg", "christmas_tree.png", "christmas_tree.webp", "tree.jpg", "tree.png"):
        exact = STATIC_DIR / name
        if exact.is_file():
            return exact
    candidates = [
        p for p in STATIC_DIR.iterdir()
        if p.is_file() and p.suffix.lower() in IMG_EXTS
    ]
    if not candidates:
        return None
    preferred = [
        p for p in candidates
        if any(k in p.stem.lower() for k in ("christmas", "tree", "xmas", "ёлка", "elka"))
    ]
    return preferred[0] if preferred else None


@app.route("/api/accounts", methods=["GET"])
def api_get_accounts():
    current_email = str(session.get("user_email", "")).strip().lower()
    return jsonify({"ok": True, "accounts": _all_accounts_for_client(current_email)})


@app.route("/api/accounts/migrate", methods=["POST"])
def api_migrate_legacy_accounts():
    """One-time import of existing browser accounts when the server DB is empty."""
    payload = request.get_json(silent=True) or {}
    legacy = payload.get("accounts") if isinstance(payload.get("accounts"), dict) else {}
    current_email = str(payload.get("current_email", "")).strip().lower()
    inserted = 0
    with _db_connect() as conn:
        # INSERT OR IGNORE импортирует только отсутствующие записи и никогда не затирает
        # уже существующие серверные аккаунты. Это позволяет перенести старые аккаунты
        # даже после того, как на сервере появились новые регистрации.
        now = int(__import__("time").time() * 1000)
        for raw_email, raw_acc in legacy.items():
            email = str(raw_email or "").strip().lower()
            if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
                continue
            raw_acc = raw_acc if isinstance(raw_acc, dict) else {}
            old_hash = str(raw_acc.get("passwordHash", ""))
            if not re.fullmatch(r"[0-9a-f]{64}", old_hash):
                continue
            data = _clean_account_data(raw_acc, email)
            attempts = max(0, min(1000000, int(raw_acc.get("sixtySevenAttempts", 0) or 0)))
            banned_until = max(0, int(raw_acc.get("sixtySevenBannedUntil", 0) or 0))
            account_banned = 1 if raw_acc.get("sixtySevenAccountBanned") is True else 0
            cursor = conn.execute(
                "INSERT OR IGNORE INTO accounts (email,password_hash,account_json,sixty_seven_attempts,sixty_seven_banned_until,sixty_seven_account_banned,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (email, generate_password_hash(old_hash, method="pbkdf2:sha256:600000"), json.dumps(data, ensure_ascii=False), attempts, banned_until, account_banned, now, now),
            )
            if cursor.rowcount > 0:
                inserted += 1
        conn.commit()
    if current_email:
        local_current = legacy.get(current_email) if isinstance(legacy, dict) else None
        supplied_hash = str(local_current.get("passwordHash", "")) if isinstance(local_current, dict) else ""
        with _db_connect() as conn:
            saved = conn.execute("SELECT password_hash FROM accounts WHERE email=?", (current_email,)).fetchone()
        # Восстанавливаем сессию только если браузер предъявил сохранённый парольный хеш этого аккаунта.
        try:
            can_restore_session = bool(saved and re.fullmatch(r"[0-9a-f]{64}", supplied_hash) and check_password_hash(saved["password_hash"], supplied_hash))
        except (ValueError, TypeError):
            can_restore_session = False
        if can_restore_session:
            session.clear()
            session["user_email"] = current_email
            session.permanent = True
    return jsonify({"ok": True, "migrated": inserted})


@app.route("/api/auth/register", methods=["POST"])
def api_register_account():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    password_token = str(payload.get("password_hash", ""))
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        return jsonify({"ok": False, "error": "invalid_email"}), 400
    if not re.fullmatch(r"[0-9a-f]{64}", password_token):
        return jsonify({"ok": False, "error": "invalid_password"}), 400
    account_data = _clean_account_data(payload.get("account"), email)
    now = int(__import__("time").time() * 1000)
    with _db_connect() as conn:
        existing = conn.execute("SELECT 1 FROM accounts WHERE email=?", (email,)).fetchone()
        if existing:
            return jsonify({"ok": False, "error": "account_exists"}), 409
        all_rows = conn.execute("SELECT account_json FROM accounts").fetchall()
        wanted_username = account_data["username"]
        for row in all_rows:
            try:
                saved_username = json.loads(row["account_json"]).get("username", "")
            except Exception:
                saved_username = ""
            if str(saved_username).lower() == wanted_username:
                return jsonify({"ok": False, "error": "username_taken"}), 409
        conn.execute(
            "INSERT INTO accounts (email,password_hash,account_json,created_at,updated_at) VALUES (?,?,?,?,?)",
            (email, generate_password_hash(password_token, method="pbkdf2:sha256:600000"), json.dumps(account_data, ensure_ascii=False), now, now),
        )
        conn.commit()
    session.clear()
    session["user_email"] = email
    session.permanent = True
    with _db_connect() as conn:
        row = conn.execute("SELECT * FROM accounts WHERE email=?", (email,)).fetchone()
    return jsonify({"ok": True, "account": _account_from_row(row)})


@app.route("/api/auth/login", methods=["POST"])
def api_login_account():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    password_token = str(payload.get("password_hash", ""))
    with _db_connect() as conn:
        row = conn.execute("SELECT * FROM accounts WHERE email=?", (email,)).fetchone()
    if not row or not re.fullmatch(r"[0-9a-f]{64}", password_token):
        return jsonify({"ok": False, "error": "invalid_credentials"}), 401
    try:
        password_ok = check_password_hash(row["password_hash"], password_token)
    except (ValueError, TypeError):
        password_ok = False
    if not password_ok:
        return jsonify({"ok": False, "error": "invalid_credentials"}), 401
    # Заблокированному пользователю разрешён ограниченный вход только для просмотра профиля и статуса.
    session.clear()
    session["user_email"] = email
    session.permanent = True
    return jsonify({"ok": True, "account": _account_from_row(row), "banned": bool(row["sixty_seven_account_banned"])})


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/accounts/save", methods=["POST"])
def api_save_accounts():
    current_email = str(session.get("user_email", "")).strip().lower()
    if not current_email:
        return jsonify({"ok": False, "error": "not_authenticated"}), 401
    payload = request.get_json(silent=True) or {}
    accounts = payload.get("accounts") if isinstance(payload.get("accounts"), dict) else {}
    now = int(__import__("time").time() * 1000)
    with _db_connect() as conn:
        for raw_email, raw_acc in accounts.items():
            email = str(raw_email or "").strip().lower()
            row = conn.execute("SELECT account_json FROM accounts WHERE email=?", (email,)).fetchone()
            if not row:
                continue
            try:
                old_data = json.loads(row["account_json"] or "{}")
            except Exception:
                old_data = {}
            new_data = _clean_account_data(raw_acc, email)
            if email != current_email:
                # Пользователь может отправлять/обрабатывать запросы дружбы, но не редактировать чужой профиль.
                if new_data.get("friendRequests"):
                    old_data["friendRequests"] = new_data["friendRequests"]
                if new_data.get("notifications"):
                    old_data["notifications"] = new_data["notifications"]
                if current_email in (new_data.get("friends") or []):
                    old_data["friends"] = new_data["friends"]
                new_data = _clean_account_data(old_data, email)
            conn.execute("UPDATE accounts SET account_json=?, updated_at=? WHERE email=?", (json.dumps(new_data, ensure_ascii=False), now, email))
        conn.commit()
    return jsonify({"ok": True})


@app.route("/api/penalty/attempt", methods=["POST"])
def api_record_67_attempt():
    email = str(session.get("user_email", "")).strip().lower()
    if not email:
        return jsonify({"ok": False, "error": "not_authenticated"}), 401
    now = int(__import__("time").time() * 1000)
    ban_ms = 24 * 60 * 60 * 1000
    with _db_connect() as conn:
        row = conn.execute("SELECT * FROM accounts WHERE email=?", (email,)).fetchone()
        if not row:
            session.clear()
            return jsonify({"ok": False, "error": "account_not_found"}), 404
        attempts = int(row["sixty_seven_attempts"] or 0)
        banned_until = int(row["sixty_seven_banned_until"] or 0)
        account_banned = bool(row["sixty_seven_account_banned"])
        if account_banned:
            outcome = "permanent"
        elif banned_until > now:
            outcome = "temporary"
        else:
            attempts += 1
            if attempts == 1:
                outcome = "warning"
            elif attempts == 2:
                banned_until = now + ban_ms
                outcome = "temporary"
            else:
                account_banned = True
                outcome = "permanent"
        conn.execute(
            "UPDATE accounts SET sixty_seven_attempts=?, sixty_seven_banned_until=?, sixty_seven_account_banned=?, updated_at=? WHERE email=?",
            (attempts, banned_until, 1 if account_banned else 0, now, email),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM accounts WHERE email=?", (email,)).fetchone()
    return jsonify({"ok": True, "outcome": outcome, "account": _account_from_row(row)})


@app.route("/api/owner-auth", methods=["POST"])
def owner_auth():
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", "")).strip()
    if key and key == OWNER_KEY:
        resp = jsonify({"ok": True})
        resp.set_cookie("timluck_owner_key", key, httponly=True, samesite="Lax")
        return resp
    return jsonify({"ok": False}), 403


@app.route("/tank-asset")
def tank_asset():
    tank_path = find_tank_file()
    if not tank_path:
        abort(404)
    return send_from_directory(STATIC_DIR, tank_path.name)


@app.route("/christmas-tree-asset")
def christmas_tree_asset():
    tree_path = find_christmas_tree_file()
    if not tree_path:
        abort(404)
    return send_from_directory(STATIC_DIR, tree_path.name)


HTML_PAGE = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title id="doc-title">🎄 TimLuck 🎄</title>

<style>
:root {
    --ease-smooth: cubic-bezier(0.22, 1, 0.36, 1);
    --ease-spring: cubic-bezier(0.34, 1.38, 0.64, 1);
    --bg-main:
        radial-gradient(circle at 22% 18%, rgba(255, 255, 255, 0.85), transparent 42%),
        radial-gradient(circle at 78% 28%, rgba(164, 206, 255, 0.72), transparent 46%),
        radial-gradient(circle at 30% 78%, rgba(182, 219, 255, 0.78), transparent 48%),
        radial-gradient(circle at 82% 85%, rgba(138, 190, 252, 0.65), transparent 45%),
        linear-gradient(180deg, #b8d7ff 0%, #d8e9ff 48%, #bcd9ff 100%);
    --ink: #5a7796;
    --ink-strong: #496787;
    --glass-fill: linear-gradient(155deg, rgba(255, 255, 255, 0.66) 0%, rgba(224, 240, 255, 0.34) 52%, rgba(196, 224, 255, 0.48) 100%);
    --glass-border: rgba(255, 255, 255, 0.88);
    --glass-shadow:
        0 14px 28px rgba(96, 136, 184, 0.16),
        0 4px 10px rgba(255, 255, 255, 0.65),
        inset 0 2px 6px rgba(255, 255, 255, 0.95),
        inset 0 -6px 14px rgba(135, 178, 226, 0.25);
    --equal-fill: linear-gradient(155deg, rgba(220, 238, 255, 0.72) 0%, rgba(154, 196, 248, 0.52) 55%, rgba(126, 177, 244, 0.62) 100%);
    --equal-glow: 0 0 26px rgba(130, 184, 252, 0.45);
    --card-surface: rgba(255, 255, 255, 0.54);
    --card-surface-hover: rgba(255, 255, 255, 0.76);
}


/* Анимированный школьный фон */
.school-stage, .space-stage {
    position: fixed; inset: 0; z-index: 1; pointer-events: none;
    overflow: hidden; opacity: 0; visibility: hidden;
    transition: opacity .55s ease, visibility .55s ease;
}
body.theme-school .school-stage,
body.theme-space .space-stage { opacity: 1; visibility: visible; }
.school-notebook-lines {
    position: absolute; inset: 0;
    opacity: .18;
    background: repeating-linear-gradient(0deg, transparent 0 37px, #6f9bc5 38px 39px);
    mask-image: linear-gradient(90deg, transparent, #000 18%, #000 82%, transparent);
}
.school-notebook-lines::after {
    content: ""; position: absolute; top: 0; bottom: 0; left: 12%;
    border-left: 2px solid rgba(220,95,95,.5);
}
.school-doodle, .school-paper-plane, .school-pencil, .school-book, .school-chalk {
    position: absolute; user-select: none; filter: drop-shadow(0 8px 10px rgba(91,67,35,.14));
}
.school-doodle { color: rgba(163,111,45,.48); font-weight: 900; }
.doodle-star { top: 13%; left: 8%; font-size: clamp(36px,6vw,76px); animation: school-wiggle 5s ease-in-out infinite; }
.doodle-abc { top: 25%; right: 7%; font-size: clamp(24px,4vw,48px); transform: rotate(9deg); animation: school-float 7s ease-in-out infinite; }
.doodle-pi { bottom: 19%; left: 7%; font-size: clamp(42px,7vw,84px); animation: school-float 6s ease-in-out infinite reverse; }
.school-paper-plane { font-size: clamp(32px,5vw,58px); color: #fff; text-shadow: 0 3px 8px rgba(72,99,130,.35); }
.plane-one { top: 20%; left: -12%; animation: paper-flight 13s linear infinite; }
.plane-two { top: 58%; left: -15%; font-size: 34px; animation: paper-flight 17s linear 4s infinite; }
.school-pencil { right: 13%; bottom: 9%; font-size: clamp(48px,7vw,82px); transform: rotate(-24deg); animation: school-pencil-bob 4.5s ease-in-out infinite; }
.school-book { right: 8%; top: 48%; font-size: clamp(38px,6vw,66px); animation: school-float 6.5s ease-in-out infinite; }
.school-chalk { left: 35%; bottom: 8%; font-size: clamp(18px,3vw,30px); color: rgba(112,82,44,.34); transform: rotate(-5deg); animation: school-chalk-fade 5s ease-in-out infinite; }
@keyframes paper-flight { 0% { transform: translate3d(0,0,0) rotate(-8deg); } 50% { transform: translate3d(60vw,-9vh,0) rotate(7deg); } 100% { transform: translate3d(125vw,4vh,0) rotate(-5deg); } }
@keyframes school-float { 0%,100% { translate: 0 0; } 50% { translate: 0 -18px; } }
@keyframes school-wiggle { 0%,100% { rotate: -10deg; } 50% { rotate: 14deg; } }
@keyframes school-pencil-bob { 0%,100% { translate: 0 0; rotate: -24deg; } 50% { translate: -8px -14px; rotate: -14deg; } }
@keyframes school-chalk-fade { 0%,100% { opacity: .35; } 50% { opacity: .78; } }

/* Анимированный космос */
.space-stars {
    position: absolute; inset: 0; opacity: .72;
    background-image: radial-gradient(2px 2px at 12% 22%, #fff 50%, transparent 60%), radial-gradient(1.5px 1.5px at 33% 72%, #d8e7ff 50%, transparent 60%), radial-gradient(2px 2px at 76% 18%, #fff 50%, transparent 60%), radial-gradient(1.5px 1.5px at 88% 66%, #c8d6ff 50%, transparent 60%), radial-gradient(2px 2px at 55% 42%, #fff 50%, transparent 60%);
    background-size: 260px 220px;
    animation: star-twinkle 4s ease-in-out infinite alternate;
}
.space-planet { position: absolute; border-radius: 50%; box-shadow: inset -18px -14px 28px rgba(0,0,0,.28), 0 0 38px rgba(140,153,255,.18); }
.planet-one { width: clamp(90px,14vw,170px); height: clamp(90px,14vw,170px); right: 9%; top: 13%; background: radial-gradient(circle at 30% 28%, #ffc5a4, #c56b9b 48%, #533d86 78%); animation: planet-drift 9s ease-in-out infinite; }
.planet-two { width: clamp(48px,8vw,92px); height: clamp(48px,8vw,92px); left: 8%; bottom: 14%; background: radial-gradient(circle at 30% 28%, #a9f1ed, #438db8 58%, #315078); animation: planet-drift 7s ease-in-out infinite reverse; }
.space-orbit { position: absolute; width: clamp(150px,22vw,260px); height: clamp(52px,7vw,82px); right: calc(9% - 42px); top: calc(13% + 48px); border: 2px solid rgba(207,206,255,.52); border-radius: 50%; transform: rotate(-22deg); animation: orbit-spin 18s linear infinite; }
.space-rocket { position: absolute; left: -10%; bottom: 24%; font-size: clamp(48px,7vw,82px); filter: drop-shadow(0 0 18px rgba(255,190,115,.55)); animation: rocket-cruise 19s linear infinite; }
.space-comet { position: absolute; top: 35%; left: -8%; font-size: 48px; color: #fff1b7; text-shadow: 0 0 20px #fff; animation: comet-dash 11s ease-in infinite; }
@keyframes star-twinkle { from { opacity: .42; } to { opacity: .95; } }
@keyframes planet-drift { 0%,100% { translate: 0 0; } 50% { translate: 0 -16px; } }
@keyframes orbit-spin { to { rotate: 360deg; } }
@keyframes rocket-cruise { 0% { transform: translate(-5vw,10vh) rotate(-18deg); } 45% { transform: translate(52vw,-10vh) rotate(-8deg); } 100% { transform: translate(120vw,-2vh) rotate(8deg); } }
@keyframes comet-dash { 0% { transform: translate(-5vw,-5vh) scale(.5); opacity: 0; } 15% { opacity: 1; } 75% { opacity: .9; } 100% { transform: translate(120vw,45vh) scale(1.3); opacity: 0; } }
@media (prefers-reduced-motion: reduce) {
    .school-stage *, .space-stage * { animation-duration: 30s !important; }
}

/* Обычные цвета */
body.theme-dark {
    --bg-main:
        radial-gradient(circle at 20% 16%, rgba(86, 114, 158, 0.35), transparent 45%),
        radial-gradient(circle at 82% 26%, rgba(62, 82, 128, 0.32), transparent 48%),
        radial-gradient(circle at 50% 88%, rgba(45, 62, 98, 0.45), transparent 55%),
        linear-gradient(180deg, #161d2b 0%, #1e283b 52%, #131924 100%);
    --ink: #b8cae0;
    --ink-strong: #e4eef9;
    --glass-fill: linear-gradient(155deg, rgba(64, 84, 118, 0.56) 0%, rgba(38, 51, 76, 0.44) 55%, rgba(28, 38, 58, 0.58) 100%);
    --glass-border: rgba(185, 214, 248, 0.34);
    --glass-shadow:
        0 14px 28px rgba(6, 10, 18, 0.45),
        0 4px 10px rgba(130, 168, 218, 0.12),
        inset 0 2px 6px rgba(215, 234, 255, 0.24),
        inset 0 -6px 14px rgba(10, 16, 28, 0.45);
    --equal-fill: linear-gradient(155deg, rgba(102, 146, 214, 0.65) 0%, rgba(68, 108, 174, 0.55) 55%, rgba(52, 86, 146, 0.68) 100%);
    --equal-glow: 0 0 26px rgba(96, 148, 228, 0.35);
    --card-surface: rgba(54, 72, 102, 0.52);
    --card-surface-hover: rgba(74, 98, 138, 0.72);
}

body.theme-light {
    --bg-main:
        radial-gradient(circle at 22% 18%, rgba(255, 255, 255, 0.96), transparent 45%),
        radial-gradient(circle at 78% 28%, rgba(236, 244, 255, 0.9), transparent 48%),
        radial-gradient(circle at 40% 82%, rgba(242, 247, 255, 0.92), transparent 52%),
        linear-gradient(180deg, #eef4fc 0%, #f9fbff 52%, #e6effa 100%);
    --ink: #5c7088;
    --ink-strong: #3b4f68;
    --glass-fill: linear-gradient(155deg, rgba(255, 255, 255, 0.86) 0%, rgba(244, 248, 255, 0.62) 55%, rgba(228, 238, 252, 0.76) 100%);
    --glass-border: rgba(255, 255, 255, 0.96);
    --glass-shadow:
        0 14px 28px rgba(120, 145, 178, 0.14),
        0 4px 10px rgba(255, 255, 255, 0.9),
        inset 0 2px 6px rgba(255, 255, 255, 1),
        inset 0 -6px 14px rgba(175, 198, 226, 0.22);
    --equal-fill: linear-gradient(155deg, rgba(235, 244, 255, 0.92) 0%, rgba(196, 218, 248, 0.72) 55%, rgba(174, 202, 240, 0.82) 100%);
    --equal-glow: 0 0 24px rgba(154, 188, 236, 0.35);
    --card-surface: rgba(255, 255, 255, 0.78);
    --card-surface-hover: rgba(255, 255, 255, 0.96);
}

body.theme-purple {
    --bg-main:
        radial-gradient(circle at 20% 18%, rgba(244, 224, 255, 0.88), transparent 44%),
        radial-gradient(circle at 80% 28%, rgba(198, 162, 255, 0.72), transparent 48%),
        radial-gradient(circle at 35% 82%, rgba(216, 184, 255, 0.78), transparent 50%),
        linear-gradient(180deg, #cfb6ff 0%, #e7d8ff 50%, #c6a8ff 100%);
    --ink: #6c5394;
    --ink-strong: #533b7a;
    --glass-fill: linear-gradient(155deg, rgba(255, 250, 255, 0.7) 0%, rgba(235, 216, 255, 0.38) 52%, rgba(212, 186, 255, 0.52) 100%);
    --glass-border: rgba(255, 250, 255, 0.9);
    --glass-shadow:
        0 14px 28px rgba(126, 94, 178, 0.18),
        0 4px 10px rgba(255, 255, 255, 0.68),
        inset 0 2px 6px rgba(255, 255, 255, 0.95),
        inset 0 -6px 14px rgba(166, 132, 224, 0.26);
    --equal-fill: linear-gradient(155deg, rgba(238, 222, 255, 0.78) 0%, rgba(188, 152, 248, 0.56) 55%, rgba(164, 124, 238, 0.66) 100%);
    --equal-glow: 0 0 26px rgba(168, 128, 244, 0.45);
    --card-surface: rgba(255, 250, 255, 0.56);
    --card-surface-hover: rgba(255, 250, 255, 0.78);
}

body.theme-blue {
    --bg-main:
        radial-gradient(circle at 22% 18%, rgba(224, 244, 255, 0.88), transparent 42%),
        radial-gradient(circle at 78% 28%, rgba(132, 192, 255, 0.74), transparent 46%),
        radial-gradient(circle at 30% 78%, rgba(154, 208, 255, 0.78), transparent 48%),
        radial-gradient(circle at 82% 85%, rgba(102, 172, 252, 0.68), transparent 45%),
        linear-gradient(180deg, #9ecbff 0%, #c8e3ff 48%, #96c4ff 100%);
    --ink: #466c96;
    --ink-strong: #32557d;
    --glass-fill: linear-gradient(155deg, rgba(255, 255, 255, 0.68) 0%, rgba(210, 235, 255, 0.36) 52%, rgba(176, 214, 255, 0.5) 100%);
    --glass-border: rgba(255, 255, 255, 0.9);
    --glass-shadow:
        0 14px 28px rgba(72, 122, 178, 0.18),
        0 4px 10px rgba(255, 255, 255, 0.68),
        inset 0 2px 6px rgba(255, 255, 255, 0.95),
        inset 0 -6px 14px rgba(112, 166, 226, 0.28);
    --equal-fill: linear-gradient(155deg, rgba(208, 234, 255, 0.76) 0%, rgba(126, 184, 250, 0.56) 55%, rgba(96, 162, 242, 0.66) 100%);
    --equal-glow: 0 0 26px rgba(104, 172, 252, 0.48);
    --card-surface: rgba(255, 255, 255, 0.55);
    --card-surface-hover: rgba(255, 255, 255, 0.76);
}

body.theme-emerald {
    --bg-main:
        radial-gradient(circle at 20% 18%, rgba(218, 255, 238, 0.9), transparent 44%),
        radial-gradient(circle at 80% 26%, rgba(118, 228, 178, 0.68), transparent 48%),
        radial-gradient(circle at 35% 84%, rgba(156, 240, 202, 0.75), transparent 50%),
        linear-gradient(180deg, #a8eccb 0%, #d4f8e7 50%, #9ce3c1 100%);
    --ink: #2c6e52;
    --ink-strong: #194d37;
    --glass-fill: linear-gradient(155deg, rgba(250, 255, 252, 0.72) 0%, rgba(206, 248, 228, 0.38) 52%, rgba(172, 234, 206, 0.5) 100%);
    --glass-border: rgba(255, 255, 255, 0.92);
    --glass-shadow:
        0 14px 28px rgba(34, 112, 78, 0.16),
        0 4px 10px rgba(255, 255, 255, 0.7),
        inset 0 2px 6px rgba(255, 255, 255, 0.95),
        inset 0 -6px 14px rgba(88, 182, 140, 0.25);
    --equal-fill: linear-gradient(155deg, rgba(196, 246, 222, 0.8) 0%, rgba(104, 204, 158, 0.58) 55%, rgba(72, 178, 132, 0.68) 100%);
    --equal-glow: 0 0 26px rgba(88, 198, 150, 0.45);
    --card-surface: rgba(250, 255, 252, 0.58);
    --card-surface-hover: rgba(255, 255, 255, 0.8);
}

body.theme-sunset {
    --bg-main:
        radial-gradient(circle at 20% 18%, rgba(255, 232, 204, 0.92), transparent 44%),
        radial-gradient(circle at 80% 26%, rgba(255, 168, 138, 0.72), transparent 48%),
        radial-gradient(circle at 35% 84%, rgba(255, 198, 168, 0.78), transparent 50%),
        linear-gradient(180deg, #ffc4a8 0%, #ffe3d2 50%, #ffb596 100%);
    --ink: #8a4734;
    --ink-strong: #612c1d;
    --glass-fill: linear-gradient(155deg, rgba(255, 250, 246, 0.74) 0%, rgba(255, 218, 198, 0.42) 52%, rgba(255, 192, 166, 0.52) 100%);
    --glass-border: rgba(255, 252, 250, 0.92);
    --glass-shadow:
        0 14px 28px rgba(158, 76, 52, 0.16),
        0 4px 10px rgba(255, 255, 255, 0.72),
        inset 0 2px 6px rgba(255, 255, 255, 0.96),
        inset 0 -6px 14px rgba(224, 128, 98, 0.25);
    --equal-fill: linear-gradient(155deg, rgba(255, 212, 190, 0.84) 0%, rgba(248, 148, 114, 0.62) 55%, rgba(232, 118, 86, 0.7) 100%);
    --equal-glow: 0 0 26px rgba(246, 138, 104, 0.45);
    --card-surface: rgba(255, 250, 246, 0.6);
    --card-surface-hover: rgba(255, 252, 250, 0.82);
}

body.theme-lavender {
    --bg-main:
        radial-gradient(circle at 22% 18%, rgba(246, 240, 255, 0.94), transparent 44%),
        radial-gradient(circle at 80% 28%, rgba(212, 196, 250, 0.7), transparent 48%),
        radial-gradient(circle at 35% 84%, rgba(226, 214, 255, 0.78), transparent 50%),
        linear-gradient(180deg, #e2d8fc 0%, #f3efff 50%, #d8ccf8 100%);
    --ink: #5d5282;
    --ink-strong: #3e355e;
    --glass-fill: linear-gradient(155deg, rgba(255, 254, 255, 0.8) 0%, rgba(236, 228, 255, 0.46) 52%, rgba(216, 204, 248, 0.56) 100%);
    --glass-border: rgba(255, 255, 255, 0.95);
    --glass-shadow:
        0 14px 28px rgba(96, 82, 142, 0.15),
        0 4px 10px rgba(255, 255, 255, 0.78),
        inset 0 2px 6px rgba(255, 255, 255, 0.98),
        inset 0 -6px 14px rgba(154, 138, 208, 0.22);
    --equal-fill: linear-gradient(155deg, rgba(230, 222, 255, 0.88) 0%, rgba(182, 162, 242, 0.64) 55%, rgba(158, 136, 228, 0.72) 100%);
    --equal-glow: 0 0 24px rgba(164, 142, 232, 0.4);
    --card-surface: rgba(255, 254, 255, 0.66);
    --card-surface-hover: rgba(255, 255, 255, 0.86);
}

body.theme-amber {
    --bg-main:
        radial-gradient(circle at 20% 18%, rgba(255, 248, 214, 0.94), transparent 44%),
        radial-gradient(circle at 80% 26%, rgba(255, 208, 102, 0.72), transparent 48%),
        radial-gradient(circle at 35% 84%, rgba(255, 226, 148, 0.8), transparent 50%),
        linear-gradient(180deg, #ffe299 0%, #fff4cf 50%, #ffd778 100%);
    --ink: #7d5b18;
    --ink-strong: #543b0a;
    --glass-fill: linear-gradient(155deg, rgba(255, 253, 242, 0.78) 0%, rgba(255, 236, 178, 0.44) 52%, rgba(255, 218, 128, 0.54) 100%);
    --glass-border: rgba(255, 254, 245, 0.94);
    --glass-shadow:
        0 14px 28px rgba(148, 108, 26, 0.16),
        0 4px 10px rgba(255, 255, 255, 0.78),
        inset 0 2px 6px rgba(255, 255, 255, 0.98),
        inset 0 -6px 14px rgba(218, 168, 56, 0.25);
    --equal-fill: linear-gradient(155deg, rgba(255, 234, 168, 0.88) 0%, rgba(248, 192, 76, 0.66) 55%, rgba(232, 168, 46, 0.74) 100%);
    --equal-glow: 0 0 26px rgba(245, 186, 62, 0.45);
    --card-surface: rgba(255, 253, 242, 0.64);
    --card-surface-hover: rgba(255, 255, 250, 0.86);
}

/* Украшенные темы */
body.theme-flowers {
    --bg-main:
        radial-gradient(circle at 18% 18%, rgba(255, 228, 238, 0.92), transparent 44%),
        radial-gradient(circle at 82% 24%, rgba(255, 194, 218, 0.76), transparent 48%),
        radial-gradient(circle at 28% 82%, rgba(212, 242, 224, 0.78), transparent 52%),
        radial-gradient(circle at 84% 84%, rgba(235, 206, 255, 0.72), transparent 48%),
        linear-gradient(180deg, #ffd8e6 0%, #ffeef4 50%, #e5f6ec 100%);
    --ink: #7d4962;
    --ink-strong: #582c42;
    --glass-fill: linear-gradient(155deg, rgba(255, 250, 252, 0.74) 0%, rgba(255, 224, 236, 0.44) 55%, rgba(226, 246, 234, 0.52) 100%);
    --glass-border: rgba(255, 252, 254, 0.94);
    --glass-shadow:
        0 14px 28px rgba(154, 88, 120, 0.16),
        0 4px 10px rgba(255, 255, 255, 0.75),
        inset 0 2px 6px rgba(255, 255, 255, 0.98),
        inset 0 -6px 14px rgba(214, 154, 182, 0.24);
    --equal-fill: linear-gradient(155deg, rgba(255, 214, 230, 0.88) 0%, rgba(244, 154, 190, 0.68) 58%, rgba(164, 218, 186, 0.68) 100%);
    --equal-glow: 0 0 26px rgba(242, 148, 186, 0.44);
    --card-surface: rgba(255, 250, 252, 0.62);
    --card-surface-hover: rgba(255, 252, 254, 0.84);
}

body.theme-christmas {
    --bg-main:
        radial-gradient(circle at 20% 15%, rgba(255, 224, 130, 0.28), transparent 45%),
        radial-gradient(circle at 82% 24%, rgba(220, 56, 72, 0.28), transparent 50%),
        linear-gradient(180deg, #13263a 0%, #2a1822 52%, #142b22 100%);
    --ink: #f6e7c8;
    --ink-strong: #ffffff;
    --glass-fill: linear-gradient(155deg, rgba(46, 24, 30, 0.72) 0%, rgba(128, 28, 40, 0.56) 55%, rgba(22, 74, 50, 0.64) 100%);
    --glass-border: rgba(255, 222, 148, 0.78);
    --glass-shadow:
        0 14px 28px rgba(10, 14, 22, 0.45),
        0 4px 12px rgba(255, 204, 102, 0.24),
        inset 0 1.5px 5px rgba(255, 244, 210, 0.45),
        inset 0 -6px 14px rgba(14, 42, 28, 0.45);
    --equal-fill: linear-gradient(135deg, #e03e4e 0%, #c42738 55%, #1f7a4c 100%);
    --equal-glow: 0 0 24px rgba(255, 198, 92, 0.4);
    --card-surface: rgba(34, 20, 26, 0.68);
    --card-surface-hover: rgba(54, 28, 36, 0.82);
}

body.theme-neon {
    --bg-main:
        radial-gradient(circle at 18% 20%, rgba(56, 189, 248, 0.28), transparent 46%),
        radial-gradient(circle at 82% 28%, rgba(232, 121, 249, 0.26), transparent 48%),
        radial-gradient(circle at 50% 88%, rgba(129, 140, 248, 0.28), transparent 55%),
        linear-gradient(180deg, #090d1a 0%, #13112b 52%, #080c18 100%);
    --ink: #bae6fd;
    --ink-strong: #ffffff;
    --glass-fill: linear-gradient(155deg, rgba(28, 34, 68, 0.72) 0%, rgba(44, 24, 76, 0.58) 55%, rgba(16, 46, 78, 0.68) 100%);
    --glass-border: rgba(125, 211, 252, 0.72);
    --glass-shadow:
        0 0 22px rgba(56, 189, 248, 0.25),
        0 14px 28px rgba(4, 6, 14, 0.6),
        inset 0 1.5px 6px rgba(232, 121, 249, 0.35),
        inset 0 -6px 14px rgba(14, 22, 48, 0.55);
    --equal-fill: linear-gradient(135deg, #38bdf8 0%, #a855f7 55%, #ec4899 100%);
    --equal-glow: 0 0 28px rgba(168, 85, 247, 0.65);
    --card-surface: rgba(24, 30, 62, 0.66);
    --card-surface-hover: rgba(38, 46, 92, 0.84);
}

body.theme-frost {
    --bg-main:
        radial-gradient(circle at 20% 16%, rgba(255, 255, 255, 0.96), transparent 44%),
        radial-gradient(circle at 80% 24%, rgba(125, 211, 252, 0.65), transparent 48%),
        radial-gradient(circle at 35% 84%, rgba(186, 230, 253, 0.8), transparent 52%),
        linear-gradient(180deg, #8ecae6 0%, #d8f3ff 50%, #72b5d6 100%);
    --ink: #1e4b66;
    --ink-strong: #0d2c40;
    --glass-fill: linear-gradient(155deg, rgba(255, 255, 255, 0.82) 0%, rgba(204, 240, 255, 0.48) 55%, rgba(164, 224, 252, 0.6) 100%);
    --glass-border: rgba(255, 255, 255, 0.98);
    --glass-shadow:
        0 0 24px rgba(125, 211, 252, 0.45),
        0 14px 28px rgba(24, 68, 96, 0.18),
        inset 0 2px 8px rgba(255, 255, 255, 1),
        inset 0 -6px 14px rgba(110, 184, 220, 0.28);
    --equal-fill: linear-gradient(155deg, rgba(186, 236, 255, 0.9) 0%, rgba(92, 186, 232, 0.68) 55%, rgba(56, 158, 210, 0.78) 100%);
    --equal-glow: 0 0 28px rgba(92, 186, 232, 0.55);
    --card-surface: rgba(245, 252, 255, 0.68);
    --card-surface-hover: rgba(255, 255, 255, 0.9);
}

body.theme-tanks {
    --bg-main:
        radial-gradient(circle at 20% 15%, rgba(255, 255, 255, 0.94), transparent 42%),
        radial-gradient(circle at 80% 25%, rgba(165, 202, 232, 0.68), transparent 50%),
        radial-gradient(circle at 50% 85%, rgba(212, 228, 242, 0.85), transparent 58%),
        linear-gradient(180deg, #96b4ce 0%, #d4e4f2 54%, #8daac4 100%);
    --ink: #2c4154;
    --ink-strong: #172736;
    --glass-fill: linear-gradient(155deg, rgba(248, 252, 255, 0.68) 0%, rgba(186, 210, 230, 0.36) 55%, rgba(146, 176, 202, 0.48) 100%);
    --glass-border: rgba(255, 255, 255, 0.94);
    --glass-shadow:
        0 14px 28px rgba(28, 48, 68, 0.22),
        0 4px 10px rgba(255, 255, 255, 0.72),
        inset 0 2px 6px rgba(255, 255, 255, 0.96),
        inset 0 -6px 14px rgba(84, 116, 144, 0.28);
    --equal-fill: linear-gradient(155deg, rgba(176, 208, 236, 0.84) 0%, rgba(106, 148, 186, 0.64) 55%, rgba(76, 116, 154, 0.74) 100%);
    --equal-glow: 0 0 28px rgba(96, 146, 192, 0.5);
    --card-surface: rgba(246, 251, 255, 0.64);
    --card-surface-hover: rgba(255, 255, 255, 0.86);
}


/* Живые темы: школьный дневник */
body.theme-school {
    --bg-main:
        radial-gradient(circle at 12% 18%, rgba(255,255,255,.92), transparent 38%),
        radial-gradient(circle at 86% 22%, rgba(255,221,145,.48), transparent 42%),
        linear-gradient(145deg, #f8edcf 0%, #f5e2b9 48%, #e9d4a7 100%);
    --ink: #69543a;
    --ink-strong: #46331f;
    --glass-fill: linear-gradient(155deg, rgba(255,252,239,.86), rgba(255,241,207,.62));
    --glass-border: rgba(255,255,255,.92);
    --glass-shadow: 0 14px 28px rgba(110,79,35,.16), 0 4px 10px rgba(255,255,255,.7), inset 0 2px 6px rgba(255,255,255,.95);
    --equal-fill: linear-gradient(145deg, #f6d78e, #e9ad58);
    --equal-glow: 0 0 26px rgba(222,160,73,.38);
    --card-surface: rgba(255,250,231,.72);
    --card-surface-hover: rgba(255,255,245,.94);
}
body.theme-school .note-title-input,
body.theme-school .note-body-textarea,
body.theme-school .auth-input {
    background: rgba(255,253,241,.94);
    color: #46331f;
    border-color: rgba(145,105,55,.25);
}

/* Живые темы: космическое путешествие */
body.theme-space {
    --bg-main:
        radial-gradient(circle at 18% 20%, rgba(94,75,170,.36), transparent 38%),
        radial-gradient(circle at 82% 30%, rgba(30,151,190,.25), transparent 42%),
        linear-gradient(145deg, #10152f 0%, #20234d 52%, #111b3a 100%);
    --ink: #d7ddff;
    --ink-strong: #f4f5ff;
    --glass-fill: linear-gradient(155deg, rgba(54,62,116,.72), rgba(30,42,83,.66));
    --glass-border: rgba(190,201,255,.42);
    --glass-shadow: 0 14px 30px rgba(3,7,28,.46), inset 0 2px 7px rgba(210,220,255,.16);
    --equal-fill: linear-gradient(145deg, #7d78e8, #3c9fcb);
    --equal-glow: 0 0 28px rgba(111,132,255,.48);
    --card-surface: rgba(39,48,94,.68);
    --card-surface-hover: rgba(57,68,124,.82);
}

body.no-snow #snow-container,
body.no-snow .ground,
body.no-snow .flying-snow,
body.no-snow button.calc-btn .snow-cap {
    opacity: 0;
    pointer-events: none;
}

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
    -webkit-tap-highlight-color: transparent;
}

body {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    align-items: center;
    padding: 20px 20px 36px;
    background: var(--bg-main);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Segoe UI", Arial, sans-serif;
    overflow-x: hidden;
    position: relative;
    transition: background 0.55s var(--ease-smooth), color 0.35s var(--ease-smooth);
}

/* Единая плавная пружина для всех интерактивных кнопок */
button {
    transition:
        transform 0.24s var(--ease-spring),
        background 0.28s var(--ease-smooth),
        box-shadow 0.28s var(--ease-smooth),
        border-color 0.28s var(--ease-smooth),
        opacity 0.25s var(--ease-smooth),
        color 0.25s var(--ease-smooth);
}

.corner-add-friend-btn {
    position: fixed;
    top: 16px;
    right: 16px;
    z-index: 25;
    padding: 9px 15px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    background: var(--glass-fill);
    backdrop-filter: blur(20px) saturate(150%);
    -webkit-backdrop-filter: blur(20px) saturate(150%);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    box-shadow: var(--glass-shadow);
}

.corner-add-friend-btn:hover {
    transform: translateY(-2px) scale(1.02);
    background: var(--card-surface-hover);
}

.corner-add-friend-btn:active {
    transform: translateY(0) scale(0.94);
    transition-duration: 0.1s;
}

.corner-add-friend-btn.active-page {
    background: var(--equal-fill);
    box-shadow: var(--glass-shadow), var(--equal-glow);
}

.tank-backdrop-stage {
    position: fixed;
    inset: 0;
    z-index: 2;
    pointer-events: none;
    overflow: hidden;
    opacity: 0;
    visibility: hidden;
    transition: opacity 0.5s var(--ease-smooth), visibility 0.5s var(--ease-smooth);
}

body.theme-tanks .tank-backdrop-stage {
    opacity: 1;
    visibility: visible;
}

.big-tank-slide {
    position: absolute;
    bottom: -14px;
    left: clamp(-24px, 2vw, 24px);
    height: clamp(340px, 68vh, 660px);
    max-width: 90vw;
    width: auto;
    object-fit: contain;
    transform: translate3d(-135vw, 0, 0);
    transform-origin: 45% 92%;
    filter: drop-shadow(0 24px 38px rgba(14, 28, 44, 0.42));
    transition: transform 0.65s var(--ease-smooth);
    will-change: transform;
}

.big-tank-slide.arrived {
    transition: none;
    animation:
        big-tank-enter 2.1s cubic-bezier(0.16, 0.9, 0.24, 1) forwards,
        big-tank-rock 3.8s ease-in-out 2.1s infinite;
}

@keyframes big-tank-enter {
    0% { transform: translate3d(-135vw, 0, 0) rotate(0deg); }
    100% { transform: translate3d(0, 0, 0) rotate(0deg); }
}

@keyframes big-tank-rock {
    0%, 100% { transform: translate3d(0, 0, 0) rotate(0deg); }
    25% { transform: translate3d(0, -5px, 0) rotate(-1.6deg); }
    50% { transform: translate3d(0, 2px, 0) rotate(0.4deg); }
    75% { transform: translate3d(0, -4px, 0) rotate(1.6deg); }
}

.flowers-stage {
    position: fixed;
    inset: 0;
    z-index: 1;
    pointer-events: none;
    overflow: hidden;
    opacity: 0;
    visibility: hidden;
    transition: opacity 0.5s var(--ease-smooth), visibility 0.5s var(--ease-smooth);
}

body.theme-flowers .flowers-stage {
    opacity: 1;
    visibility: visible;
}

.flower-blossom {
    position: fixed;
    width: clamp(90px, 16vw, 175px);
    height: auto;
    opacity: 0;
    transform: scale(0.78) rotate(-10deg);
    filter: drop-shadow(0 10px 20px rgba(145, 72, 108, 0.18));
    transition: transform 0.5s var(--ease-smooth), opacity 0.5s var(--ease-smooth);
    will-change: transform, opacity;
}

.flower-blossom.top-left { top: 24px; left: clamp(8px, 3vw, 42px); }
.flower-blossom.bottom-left { bottom: 34px; left: clamp(10px, 4vw, 56px); width: clamp(105px, 18vw, 195px); }
.flower-blossom.top-right { top: 64px; right: clamp(8px, 3vw, 44px); width: clamp(84px, 14vw, 155px); }

.flower-blossom.arrived {
    transition: none;
    animation:
        flower-pop 1.15s var(--ease-smooth) forwards,
        flower-drift 4.8s ease-in-out 1.15s infinite;
}

@keyframes flower-pop {
    0% { opacity: 0; transform: scale(0.72) rotate(-12deg); }
    100% { opacity: 0.78; transform: scale(1) rotate(0deg); }
}

@keyframes flower-drift {
    0%, 100% { opacity: 0.78; transform: scale(1) translate3d(0, 0, 0) rotate(0deg); }
    50% { opacity: 0.88; transform: scale(1.03) translate3d(0, -6px, 0) rotate(3.5deg); }
}

.christmas-stage {
    position: fixed;
    inset: 0;
    z-index: 1;
    pointer-events: none;
    overflow: hidden;
    opacity: 0;
    visibility: hidden;
    transition: opacity 0.55s var(--ease-smooth), visibility 0.55s var(--ease-smooth);
}

body.theme-christmas .christmas-stage {
    opacity: 1;
    visibility: visible;
}

.christmas-tree-bg {
    position: fixed;
    inset: 0;
    width: 100%;
    height: 100%;
    object-fit: cover;
    object-position: center 42%;
    opacity: 0.72;
    filter: saturate(1.08) contrast(1.04) brightness(0.92);
    transform: scale(1.04);
    transition: opacity 0.55s var(--ease-smooth), transform 0.9s var(--ease-smooth);
}

.christmas-tree-bg.ready { transform: scale(1); }

.christmas-tree-vignette {
    position: fixed;
    inset: 0;
    background:
        radial-gradient(circle at 50% 38%, rgba(255, 214, 130, 0.14), transparent 58%),
        linear-gradient(180deg, rgba(16, 26, 40, 0.34) 0%, rgba(28, 18, 26, 0.22) 55%, rgba(235, 245, 255, 0.42) 100%);
}

.christmas-snowman {
    position: fixed;
    bottom: 24px;
    right: clamp(10px, 3vw, 44px);
    width: clamp(120px, 20vw, 210px);
    height: auto;
    z-index: 2;
    transform: translate3d(140vw, 0, 0);
    filter: drop-shadow(0 16px 26px rgba(25, 10, 14, 0.45));
    transition: transform 0.6s var(--ease-smooth);
    will-change: transform;
}

.christmas-snowman.arrived {
    transition: none;
    animation:
        snowman-enter 1.65s var(--ease-smooth) forwards,
        snowman-sway 4s ease-in-out 1.65s infinite;
}

@keyframes snowman-enter {
    0% { transform: translate3d(140vw, 0, 0) rotate(8deg); }
    100% { transform: translate3d(0, 0, 0) rotate(0deg); }
}

@keyframes snowman-sway {
    0%, 100% { transform: translate3d(0, 0, 0) rotate(0deg); }
    50% { transform: translate3d(0, -3px, 0) rotate(-2.2deg); }
}

body.theme-christmas .snow-pile {
    height: 82px;
    width: min(980px, 125vw);
    background:
        radial-gradient(circle at 18% 25%, #ffffff 0 28%, transparent 30%),
        radial-gradient(circle at 46% 18%, #ffffff 0 34%, transparent 36%),
        radial-gradient(circle at 76% 24%, #ffffff 0 30%, transparent 32%),
        linear-gradient(180deg, #ffffff 0%, #f5faff 62%, #dbe9f7 100%);
    box-shadow: 0 -8px 28px rgba(255, 248, 230, 0.9);
}

body.theme-christmas .note-title-input,
body.theme-christmas .note-body-textarea,
body.theme-christmas .auth-input {
    background: rgba(255, 250, 240, 0.92);
    color: #2b181c;
}

body.theme-christmas .favorite-slots-pill {
    background: rgba(255, 248, 234, 0.9);
    color: #5c161e;
}

.modal-overlay {
    position: fixed;
    inset: 0;
    z-index: 100;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    background: rgba(10, 16, 26, 0.48);
    backdrop-filter: blur(6px);
    -webkit-backdrop-filter: blur(6px);
    opacity: 1;
    transition: opacity 0.32s var(--ease-smooth), visibility 0.32s var(--ease-smooth);
}

.modal-overlay.hidden {
    opacity: 0;
    visibility: hidden;
    pointer-events: none;
}

.modal-overlay.auth-layer {
    z-index: 110;
}

.disclaimer-card {
    width: 100%;
    max-width: 380px;
    padding: 26px 24px;
    border-radius: 34px;
    border: 1.5px solid var(--glass-border);
    background: var(--glass-fill);
    backdrop-filter: blur(22px) saturate(150%);
    -webkit-backdrop-filter: blur(22px) saturate(150%);
    box-shadow: var(--glass-shadow), 0 20px 44px rgba(10, 16, 28, 0.45);
    color: var(--ink-strong);
    text-align: center;
    display: flex;
    flex-direction: column;
    gap: 14px;
    transform: translate3d(0, 0, 0) scale(1);
    transition: transform 0.34s var(--ease-smooth), opacity 0.3s var(--ease-smooth);
}

.modal-overlay.hidden .disclaimer-card {
    transform: translate3d(0, 14px, 0) scale(0.96);
    opacity: 0;
}

.disclaimer-badge {
    align-self: center;
    padding: 5px 14px;
    border-radius: 999px;
    border: 1px solid var(--glass-border);
    background: var(--card-surface);
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.6px;
    text-transform: uppercase;
    color: var(--ink-strong);
}

.disclaimer-card h2 {
    font-size: 23px;
    font-weight: 600;
    color: var(--ink-strong);
}

.disclaimer-card p {
    font-size: 15px;
    line-height: 1.5;
    color: var(--ink);
}

.disclaimer-email {
    display: inline-block;
    margin-top: 6px;
    padding: 7px 14px;
    border-radius: 999px;
    border: 1px solid var(--glass-border);
    background: var(--card-surface);
    color: #ffe29a;
    font-weight: 600;
    text-decoration: none;
    transition: transform 0.22s var(--ease-spring), background 0.25s var(--ease-smooth);
}

.disclaimer-email:hover {
    transform: translateY(-2px);
    background: var(--card-surface-hover);
}

.disclaimer-email:active {
    transform: scale(0.96);
}

.disclaimer-btn {
    margin-top: 4px;
    width: 100%;
    padding: 13px 20px;
    border-radius: 999px;
    border: 1.5px solid rgba(255, 224, 152, 0.88);
    background: var(--equal-fill);
    color: #ffffff;
    font-family: inherit;
    font-size: 16px;
    font-weight: 600;
    cursor: pointer;
    box-shadow: var(--glass-shadow), var(--equal-glow);
}

.disclaimer-btn:hover { transform: translateY(-2px) scale(1.01); }
.disclaimer-btn:active { transform: translateY(0) scale(0.96); transition-duration: 0.1s; }

.sixty-seven-card { max-width: 430px; }
.sixty-seven-card .disclaimer-badge { background: rgba(255, 190, 90, 0.18); }
.sixty-seven-card.penalty-warning { border-color: rgba(255, 190, 90, 0.72); }
.sixty-seven-card.penalty-temporary { border-color: rgba(236, 112, 82, 0.78); }
.sixty-seven-card.penalty-permanent { border-color: rgba(205, 55, 75, 0.9); }
#sixty-seven-details { font-weight: 650; }

.auth-mode-switch {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 8px;
    width: 100%;
}

.auth-mode-btn {
    padding: 10px 12px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
}

.auth-mode-btn:hover { transform: translateY(-1px); }
.auth-mode-btn:active { transform: scale(0.96); transition-duration: 0.1s; }

.auth-mode-btn.active {
    background: var(--equal-fill);
    box-shadow: var(--equal-glow);
}

.auth-form-box {
    width: 100%;
    display: flex;
    flex-direction: column;
    gap: 10px;
    text-align: left;
}

.auth-label {
    font-size: 13px;
    font-weight: 600;
    color: var(--ink-strong);
}

.auth-input {
    width: 100%;
    padding: 11px 14px;
    border-radius: 18px;
    border: 1.5px solid var(--glass-border);
    background: rgba(255, 255, 255, 0.82);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 14px;
    outline: none;
    transition: border-color 0.25s var(--ease-smooth), background 0.25s var(--ease-smooth), box-shadow 0.25s var(--ease-smooth);
}

.auth-input:focus {
    box-shadow: 0 0 0 3px rgba(130, 184, 252, 0.28);
}

.auth-email-pill {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 12px;
    border-radius: 16px;
    border: 1px solid var(--glass-border);
    background: var(--card-surface);
    font-size: 13px;
    color: var(--ink-strong);
    word-break: break-all;
}

.auth-link-btn {
    background: none;
    border: none;
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    text-decoration: underline;
    cursor: pointer;
    flex-shrink: 0;
}

.auth-link-btn:active { transform: scale(0.94); }

.auth-error {
    font-size: 13px;
    font-weight: 500;
    color: #ff9aa6;
    text-align: center;
    min-height: 18px;
}

.auth-ok {
    font-size: 13px;
    font-weight: 600;
    color: #8ce99a;
    text-align: center;
    min-height: 18px;
}

.auth-skip-btn {
    background: none;
    border: none;
    color: var(--ink);
    font-family: inherit;
    font-size: 13px;
    text-decoration: underline;
    cursor: pointer;
    margin-top: 2px;
}

#snow-container {
    position: fixed;
    inset: 0;
    pointer-events: none;
    z-index: 3;
    overflow: hidden;
    transition: opacity 0.4s var(--ease-smooth);
}

.snow {
    position: fixed;
    top: -20px;
    color: #ffffff;
    pointer-events: none;
    text-shadow: 0 0 8px rgba(255, 255, 255, 0.95);
    animation: snowfall linear forwards;
    will-change: transform, opacity;
}

@keyframes snowfall {
    0% { transform: translate3d(0, -4vh, 0) rotate(0deg); opacity: 0; }
    10% { opacity: .92; }
    50% { transform: translate3d(calc(var(--drift, 0px) * .45), 52vh, 0) rotate(180deg); }
    100% { transform: translate3d(var(--drift, 0px), 110vh, 0) rotate(360deg); opacity: .55; }
}

/* Разделяем позиционирование/падение (.drop-item) и нажатие/наведение (.press-fx) для плавности без рывков */
.drop-item {
    transition:
        transform 1.15s var(--ease-smooth) var(--return-delay, 0ms),
        opacity 0.9s var(--ease-smooth) var(--return-delay, 0ms);
    will-change: transform;
}

body.is-fallen .drop-item {
    transition:
        transform 1.7s cubic-bezier(0.22, 0.08, 0.55, 0.95) var(--drop-delay, 0ms),
        opacity 1.35s var(--ease-smooth) var(--drop-delay, 0ms);
    transform: translate3d(var(--drop-x, 0px), var(--drop-y, 400px), 0) rotate(var(--drop-rot, 12deg));
}

body.is-fallen .glass-title { animation: none; }

.press-fx {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 100%;
    height: 100%;
    border-radius: inherit;
    transition: transform 0.26s var(--ease-spring);
    will-change: transform;
}

body:not(.is-fallen) .calc-btn:hover .press-fx {
    transform: translateY(-3px) scale(1.03);
}

body:not(.is-fallen) .calc-btn:active .press-fx,
body:not(.is-fallen) .calc-btn.is-pressed .press-fx {
    transform: translateY(1px) scale(0.9);
    transition-duration: 0.11s;
}

.glass-title {
    position: relative;
    z-index: 8;
    padding: 20px 48px;
    border-radius: 999px;
    background: var(--glass-fill);
    backdrop-filter: blur(24px) saturate(155%);
    -webkit-backdrop-filter: blur(24px) saturate(155%);
    border: 1.5px solid var(--glass-border);
    box-shadow: var(--glass-shadow);
    margin: 0 auto 14px;
    cursor: pointer;
    user-select: none;
    animation: floating 4.8s ease-in-out infinite;
    transition: box-shadow 0.3s var(--ease-smooth), background 0.35s var(--ease-smooth);
}

.glass-title:hover {
    box-shadow:
        0 16px 32px rgba(96, 136, 184, 0.22),
        0 0 22px rgba(255, 255, 255, 0.65),
        inset 0 2px 8px rgba(255, 255, 255, 0.98);
}

.glass-title:active {
    box-shadow:
        0 8px 18px rgba(96, 136, 184, 0.16),
        inset 0 2px 6px rgba(255, 255, 255, 0.85);
}

.glass-title h1 {
    color: var(--ink-strong);
    font-size: 40px;
    font-weight: 600;
    letter-spacing: 1.5px;
    line-height: 1.1;
    text-shadow: 0 1px 6px rgba(255, 255, 255, 0.45);
}

@keyframes floating {
    0%, 100% { transform: translate3d(0, 0, 0); }
    50% { transform: translate3d(0, -6px, 0); }
}

.pages-wrap {
    width: 100%;
    max-width: 450px;
    margin: auto;
    position: relative;
    z-index: 6;
    display: grid;
}

.page-view {
    grid-area: 1 / 1;
    width: 100%;
    margin: 0 auto;
    display: none;
    flex-direction: column;
    align-items: center;
    gap: 18px;
    will-change: transform, opacity;
}

.page-view.active {
    display: flex;
    opacity: 1;
    transform: translate3d(0, 0, 0) scale(1);
}

.page-view.anim-in-right { display: flex; animation: pageInRight 0.42s var(--ease-smooth) forwards; }
.page-view.anim-in-left { display: flex; animation: pageInLeft 0.42s var(--ease-smooth) forwards; }
.page-view.anim-in-up { display: flex; animation: pageInUp 0.42s var(--ease-smooth) forwards; }
.page-view.anim-in-down { display: flex; animation: pageInDown 0.42s var(--ease-smooth) forwards; }

.page-view.anim-out-left { display: flex; pointer-events: none; z-index: 1; animation: pageOutLeft 0.34s var(--ease-smooth) forwards; }
.page-view.anim-out-right { display: flex; pointer-events: none; z-index: 1; animation: pageOutRight 0.34s var(--ease-smooth) forwards; }
.page-view.anim-out-up { display: flex; pointer-events: none; z-index: 1; animation: pageOutUp 0.34s var(--ease-smooth) forwards; }
.page-view.anim-out-down { display: flex; pointer-events: none; z-index: 1; animation: pageOutDown 0.34s var(--ease-smooth) forwards; }

@keyframes pageInRight { 0% { opacity: 0; transform: translate3d(34px, 0, 0) scale(0.98); } 100% { opacity: 1; transform: translate3d(0, 0, 0) scale(1); } }
@keyframes pageInLeft { 0% { opacity: 0; transform: translate3d(-34px, 0, 0) scale(0.98); } 100% { opacity: 1; transform: translate3d(0, 0, 0) scale(1); } }
@keyframes pageInUp { 0% { opacity: 0; transform: translate3d(0, 24px, 0) scale(0.98); } 100% { opacity: 1; transform: translate3d(0, 0, 0) scale(1); } }
@keyframes pageInDown { 0% { opacity: 0; transform: translate3d(0, -22px, 0) scale(0.98); } 100% { opacity: 1; transform: translate3d(0, 0, 0) scale(1); } }
@keyframes pageOutLeft { 0% { opacity: 1; transform: translate3d(0, 0, 0) scale(1); } 100% { opacity: 0; transform: translate3d(-28px, 0, 0) scale(0.98); } }
@keyframes pageOutRight { 0% { opacity: 1; transform: translate3d(0, 0, 0) scale(1); } 100% { opacity: 0; transform: translate3d(28px, 0, 0) scale(0.98); } }
@keyframes pageOutUp { 0% { opacity: 1; transform: translate3d(0, 0, 0) scale(1); } 100% { opacity: 0; transform: translate3d(0, -22px, 0) scale(0.98); } }
@keyframes pageOutDown { 0% { opacity: 1; transform: translate3d(0, 0, 0) scale(1); } 100% { opacity: 0; transform: translate3d(0, 24px, 0) scale(0.98); } }

.display {
    position: relative;
    width: 100%;
    min-height: 142px;
    padding: 18px 26px;
    display: flex;
    flex-direction: column;
    justify-content: flex-end;
    align-items: flex-end;
    background: var(--glass-fill);
    backdrop-filter: blur(26px) saturate(150%);
    -webkit-backdrop-filter: blur(26px) saturate(150%);
    border: 1.5px solid var(--glass-border);
    border-radius: 36px;
    box-shadow: var(--glass-shadow);
    overflow: visible;
    transition:
        opacity 0.35s var(--ease-smooth),
        filter 0.35s var(--ease-smooth),
        background 0.4s var(--ease-smooth),
        box-shadow 0.4s var(--ease-smooth);
}

.power-btn {
    position: absolute;
    top: 14px;
    left: 14px;
    width: 38px;
    height: 38px;
    border-radius: 50%;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
    color: var(--ink-strong);
    font-size: 18px;
    line-height: 1;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow:
        0 4px 10px rgba(96, 136, 184, 0.14),
        inset 0 1px 4px rgba(255, 255, 255, 0.9);
    z-index: 4;
}

.power-btn:hover { transform: scale(1.07); background: var(--card-surface-hover); }
.power-btn:active { transform: scale(0.91); transition-duration: 0.1s; }

.display-value {
    color: var(--ink);
    font-size: 70px;
    font-weight: 300;
    line-height: 1;
    letter-spacing: -1.5px;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    transition: opacity 0.25s var(--ease-smooth), transform 0.24s var(--ease-spring);
}

.display-value.pulse-pop {
    transform: translate3d(0, -2px, 0) scale(1.025);
}

.display-value.is-error { font-size: 46px; letter-spacing: 0; }
.page-view.is-off .display {
    background: linear-gradient(155deg, rgba(176, 204, 236, 0.36) 0%, rgba(145, 180, 220, 0.26) 100%);
    box-shadow: 0 10px 22px rgba(80, 115, 158, 0.12), inset 0 2px 6px rgba(255, 255, 255, 0.45);
}
.page-view.is-off .display-value { opacity: 0; }
.page-view.is-off .power-btn { background: rgba(210, 228, 248, 0.42); color: rgba(90, 119, 150, 0.55); box-shadow: inset 0 1px 3px rgba(255, 255, 255, 0.5); }
.page-view.is-off .buttons { opacity: 0.45; filter: saturate(0.45); pointer-events: none; }

.buttons {
    width: 100%;
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 15px;
    align-items: center;
    justify-items: center;
    transition: opacity 0.35s var(--ease-smooth), filter 0.35s var(--ease-smooth);
}

button.calc-btn {
    position: relative;
    width: 100%;
    aspect-ratio: 1 / 1;
    overflow: visible;
    border-radius: 50%;
    border: 1.5px solid var(--glass-border);
    background: var(--glass-fill);
    backdrop-filter: blur(24px) saturate(150%);
    -webkit-backdrop-filter: blur(24px) saturate(150%);
    color: var(--ink);
    font-family: inherit;
    font-size: 38px;
    font-weight: 400;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow: var(--glass-shadow);
}

button.calc-btn.op { font-size: 40px; color: var(--ink-strong); }
button.calc-btn.equal {
    background: var(--equal-fill);
    border-color: rgba(255, 255, 255, 0.95);
    color: var(--ink-strong);
    box-shadow: var(--glass-shadow), var(--equal-glow);
}

button.calc-btn:hover {
    box-shadow:
        0 16px 32px rgba(96, 136, 184, 0.22),
        0 0 22px rgba(255, 255, 255, 0.55),
        inset 0 2px 8px rgba(255, 255, 255, 0.98),
        inset 0 -6px 14px rgba(135, 178, 226, 0.25);
}

button.calc-btn .snow-cap {
    position: absolute;
    pointer-events: none;
    z-index: 4;
    top: -4px;
    left: 12%;
    width: 76%;
    height: 16px;
    background:
        radial-gradient(ellipse at 16% 100%, rgba(255, 255, 255, 0.98) 0 24%, transparent 26%),
        radial-gradient(ellipse at 42% 92%, #ffffff 0 35%, transparent 37%),
        radial-gradient(ellipse at 70% 96%, #ffffff 0 32%, transparent 34%),
        radial-gradient(ellipse at 90% 100%, rgba(255, 255, 255, 0.96) 0 22%, transparent 24%),
        linear-gradient(180deg, #ffffff 0%, #f4f9ff 60%, #dceeff 100%);
    border-radius: 50% 50% 35% 35% / 70% 70% 30% 30%;
    filter: drop-shadow(0 2px 4px rgba(120, 168, 220, 0.3));
    transition: height 0.35s var(--ease-smooth), opacity 0.35s var(--ease-smooth);
}

.timer-page-card,
.themes-page-card,
.notes-page-card,
.settings-page-card,
.profile-page-card,
.friends-page-card {
    width: 100%;
    padding: 24px 22px;
    border-radius: 36px;
    background: var(--glass-fill);
    backdrop-filter: blur(26px) saturate(155%);
    -webkit-backdrop-filter: blur(26px) saturate(155%);
    border: 1.5px solid var(--glass-border);
    box-shadow: var(--glass-shadow);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 14px;
    transition: background 0.4s var(--ease-smooth), border-color 0.4s var(--ease-smooth), box-shadow 0.4s var(--ease-smooth);
}

.timer-page-top {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
}

.timer-page-title {
    font-size: 21px;
    font-weight: 500;
    color: var(--ink-strong);
}

.back-calc-btn {
    padding: 8px 15px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
    box-shadow: 0 6px 14px rgba(96, 136, 184, 0.14);
    white-space: nowrap;
}

.back-calc-btn:hover { transform: translateY(-2px); background: var(--card-surface-hover); }
.back-calc-btn:active { transform: scale(0.95); transition-duration: 0.1s; }

.settings-box {
    width: 100%;
    padding: 15px 16px;
    border-radius: 26px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    display: flex;
    flex-direction: column;
    gap: 12px;
}

.profile-showcase {
    width: 100%;
    border-radius: 28px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    overflow: hidden;
    box-shadow: 0 8px 20px rgba(30, 50, 75, 0.16);
}

.profile-banner-wrap {
    position: relative;
    width: 100%;
    height: 118px;
    background:
        radial-gradient(circle at 20% 25%, rgba(255, 224, 148, 0.45), transparent 50%),
        radial-gradient(circle at 82% 30%, rgba(126, 186, 255, 0.45), transparent 55%),
        linear-gradient(135deg, rgba(64, 92, 132, 0.72) 0%, rgba(128, 52, 74, 0.62) 55%, rgba(36, 94, 72, 0.68) 100%);
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
}

.profile-banner-img {
    width: 100%;
    height: 100%;
    object-fit: cover;
    display: none;
}

.profile-banner-img.has-banner {
    display: block;
}

.profile-banner-placeholder {
    font-size: 13px;
    font-weight: 500;
    color: rgba(255, 255, 255, 0.85);
    text-shadow: 0 1px 6px rgba(0, 0, 0, 0.35);
    padding: 6px 14px;
    border-radius: 999px;
    background: rgba(15, 22, 34, 0.32);
    border: 1px solid rgba(255, 255, 255, 0.3);
}

.profile-banner-img.has-banner + .profile-banner-placeholder {
    display: none;
}

.profile-identity-bar {
    padding: 0 16px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
}

.profile-avatar-tag-row {
    margin-top: -32px;
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    position: relative;
    z-index: 2;
}

.avatar-circle {
    width: 70px;
    height: 70px;
    border-radius: 50%;
    border: 2.5px solid var(--glass-border);
    background: var(--equal-fill);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 26px;
    font-weight: 600;
    color: var(--ink-strong);
    overflow: hidden;
    flex-shrink: 0;
    box-shadow: var(--glass-shadow);
    transition: box-shadow 0.35s var(--ease-smooth), border-color 0.35s var(--ease-smooth), transform 0.28s var(--ease-spring);
}

.avatar-circle img {
    width: 100%;
    height: 100%;
    object-fit: cover;
}

.avatar-circle.first-aura {
    border-color: #fff2b2;
    animation: first-avatar-aura 2.8s ease-in-out infinite;
}

@keyframes first-avatar-aura {
    0%, 100% {
        box-shadow:
            0 0 18px rgba(120, 225, 255, 0.85),
            0 0 36px rgba(190, 130, 255, 0.55),
            var(--glass-shadow);
    }
    50% {
        box-shadow:
            0 0 26px rgba(120, 225, 255, 1),
            0 0 48px rgba(255, 205, 110, 0.72),
            var(--glass-shadow);
    }
}

.role-oval-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 7px 18px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.4px;
    border: 1.5px solid rgba(255, 255, 255, 0.92);
    box-shadow: 0 6px 16px rgba(0, 0, 0, 0.18);
    user-select: none;
    margin-bottom: 4px;
}

.role-oval-badge.owner-shimmer {
    color: #ffffff;
    background: linear-gradient(
        115deg,
        #ff5e7e 0%,
        #ffb347 22%,
        #ffe66d 42%,
        #4ecdc4 64%,
        #7b61ff 84%,
        #ff5e7e 100%
    );
    background-size: 260% 260%;
    text-shadow: 0 1px 6px rgba(15, 18, 32, 0.55);
    box-shadow: 0 0 20px rgba(255, 186, 92, 0.55), 0 6px 16px rgba(0, 0, 0, 0.22);
    animation: owner-gradient-shift 4.2s ease-in-out infinite;
}

@keyframes owner-gradient-shift {
    0% { background-position: 0% 50%; }
    50% { background-position: 100% 50%; }
    100% { background-position: 0% 50%; }
}

.role-oval-badge.helper-shimmer {
    color: #ffffff;
    background: linear-gradient(115deg, #00c6ff 0%, #7b2ff7 25%, #f107a3 50%, #ffb347 75%, #00c6ff 100%);
    background-size: 300% 300%;
    border-color: rgba(255,255,255,0.98);
    text-shadow: 0 1px 7px rgba(20, 10, 50, 0.7);
    box-shadow: 0 0 16px rgba(0, 198, 255, 0.65), 0 0 30px rgba(241, 7, 163, 0.4);
    animation: helper-gradient-flow 3s ease-in-out infinite, first-tag-glow 2.4s ease-in-out infinite;
}

@keyframes helper-gradient-flow {
    0% { background-position: 0% 50%; }
    50% { background-position: 100% 50%; }
    100% { background-position: 0% 50%; }
}

.role-oval-badge.first-luminous-aura {
    color: #ffffff;
    background: linear-gradient(
        120deg,
        #38bdf8 0%,
        #818cf8 34%,
        #e879f9 68%,
        #38bdf8 100%
    );
    background-size: 240% 240%;
    border-color: #ffffff;
    text-shadow: 0 0 10px rgba(255, 255, 255, 0.85), 0 1px 5px rgba(15, 23, 42, 0.5);
    animation: first-tag-flow 3.2s ease-in-out infinite, first-tag-glow 2.4s ease-in-out infinite;
}

@keyframes first-tag-flow {
    0% { background-position: 0% 50%; }
    50% { background-position: 100% 50%; }
    100% { background-position: 0% 50%; }
}

@keyframes first-tag-glow {
    0%, 100% {
        box-shadow:
            0 0 14px rgba(56, 189, 248, 0.85),
            0 0 28px rgba(168, 85, 247, 0.65),
            0 0 42px rgba(232, 121, 249, 0.4);
    }
    50% {
        box-shadow:
            0 0 20px rgba(56, 189, 248, 1),
            0 0 38px rgba(168, 85, 247, 0.85),
            0 0 54px rgba(232, 121, 249, 0.6);
    }
}

.role-oval-badge.newcomer-badge {
    background: var(--equal-fill);
    color: var(--ink-strong);
}

.profile-meta {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
}

.profile-name {
    font-size: 17px;
    font-weight: 600;
    color: var(--ink-strong);
    word-break: break-word;
}

.profile-username-line {
    font-size: 13px;
    font-weight: 600;
    color: var(--ink-strong);
    opacity: 0.9;
}

.profile-sub {
    font-size: 12.5px;
    color: var(--ink);
    word-break: break-all;
}

.profile-stats-row {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 2px;
}

.profile-stat-pill {
    padding: 5px 12px;
    border-radius: 999px;
    border: 1px solid var(--glass-border);
    background: var(--glass-fill);
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-strong);
    cursor: pointer;
}

.profile-stat-pill:hover { transform: translateY(-1px); }
.profile-stat-pill:active { transform: scale(0.95); transition-duration: 0.1s; }

.profile-actions {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
}

.profile-edit-card {
    width: 100%;
    padding: 14px 16px;
    border-radius: 26px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    display: flex;
    flex-direction: column;
    gap: 10px;
}

.tg-field-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
}

.tg-field-label {
    font-size: 12px;
    font-weight: 600;
    color: var(--ink);
}

.tg-username-box {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 0 12px;
    border-radius: 18px;
    border: 1.5px solid var(--glass-border);
    background: rgba(255, 255, 255, 0.82);
    transition: border-color 0.25s var(--ease-smooth), box-shadow 0.25s var(--ease-smooth);
}

.tg-username-box:focus-within {
    box-shadow: 0 0 0 3px rgba(130, 184, 252, 0.28);
}

body.theme-christmas .tg-username-box,
body.theme-neon .tg-username-box {
    background: rgba(255, 250, 240, 0.92);
}

.tg-at-prefix {
    font-size: 15px;
    font-weight: 700;
    color: #32557d;
    user-select: none;
}

.tg-username-input {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    padding: 10px 4px;
    font-family: inherit;
    font-size: 14px;
    font-weight: 500;
    color: #2b181c;
    outline: none;
}

.friends-add-row {
    width: 100%;
    display: flex;
    gap: 8px;
    align-items: center;
}

.friends-list {
    width: 100%;
    max-height: 220px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.friend-item {
    width: 100%;
    padding: 10px 14px;
    border-radius: 20px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    animation: itemFadeIn 0.32s var(--ease-smooth);
}

@keyframes itemFadeIn {
    from { opacity: 0; transform: translate3d(0, 8px, 0) scale(0.98); }
    to { opacity: 1; transform: translate3d(0, 0, 0) scale(1); }
}

.friend-item-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
}

.friend-item-nick {
    font-size: 14px;
    font-weight: 600;
    color: var(--ink-strong);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}

.friend-item-use {
    font-size: 12px;
    color: var(--ink);
}

.friend-item-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
}

.friend-view-btn {
    padding: 5px 11px;
    border-radius: 999px;
    border: 1px solid var(--glass-border);
    background: var(--equal-fill);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
}

.friend-view-btn:hover { transform: translateY(-1px); }
.friend-view-btn:active { transform: scale(0.94); transition-duration: 0.1s; }

.friend-profile-modal-card {
    max-width: 400px;
    text-align: left;
    gap: 12px;
}

.friend-profile-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
}

.friend-profile-top h2 {
    font-size: 19px;
}

.lang-grid {
    width: 100%;
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 10px;
}

.pin-pad-card {
    width: 100%;
    padding: 18px 16px;
    border-radius: 28px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
}

.pin-heading { font-size: 17px; font-weight: 600; color: var(--ink-strong); text-align: center; }
.pin-sub { font-size: 13px; line-height: 1.45; color: var(--ink); text-align: center; }

.pin-dots { display: flex; align-items: center; justify-content: center; gap: 14px; padding: 6px 0; }
.pin-dot {
    width: 18px;
    height: 18px;
    border-radius: 50%;
    border: 1.5px solid var(--glass-border);
    background: rgba(255, 255, 255, 0.28);
    box-shadow: inset 0 1px 4px rgba(96, 136, 184, 0.18);
    transition: transform 0.24s var(--ease-spring), background 0.25s var(--ease-smooth), box-shadow 0.25s var(--ease-smooth);
}

.pin-dot.filled {
    background: var(--equal-fill);
    border-color: rgba(255, 255, 255, 0.98);
    box-shadow: var(--equal-glow), inset 0 1px 3px rgba(255, 255, 255, 0.9);
    transform: scale(1.2);
}

.pin-dots.shake { animation: pin-shake 0.38s var(--ease-smooth); }

@keyframes pin-shake {
    0%, 100% { transform: translate3d(0, 0, 0); }
    20% { transform: translate3d(-8px, 0, 0); }
    40% { transform: translate3d(8px, 0, 0); }
    60% { transform: translate3d(-6px, 0, 0); }
    80% { transform: translate3d(6px, 0, 0); }
}

.pin-keypad {
    width: 100%;
    max-width: 248px;
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 11px;
    justify-items: center;
}

.pin-key-btn {
    width: 100%;
    aspect-ratio: 1 / 1;
    border-radius: 50%;
    border: 1.5px solid var(--glass-border);
    background: var(--glass-fill);
    backdrop-filter: blur(20px) saturate(150%);
    -webkit-backdrop-filter: blur(20px) saturate(150%);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 24px;
    font-weight: 400;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow: var(--glass-shadow);
}

.pin-key-btn.action { font-size: 18px; font-weight: 500; color: var(--ink); }
.pin-key-btn:hover { transform: translateY(-2px) scale(1.03); }
.pin-key-btn:active { transform: scale(0.91); transition-duration: 0.1s; }

.note-title-input,
.note-body-textarea {
    width: 100%;
    padding: 11px 14px;
    border-radius: 18px;
    border: 1.5px solid var(--glass-border);
    background: rgba(255, 255, 255, 0.72);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 14px;
    outline: none;
    transition: border-color 0.25s var(--ease-smooth), background 0.25s var(--ease-smooth), box-shadow 0.25s var(--ease-smooth);
}

.note-title-input:focus,
.note-body-textarea:focus {
    background: rgba(255, 255, 255, 0.92);
    box-shadow: 0 0 0 3px rgba(130, 184, 252, 0.28);
}

.note-body-textarea { min-height: 92px; resize: vertical; line-height: 1.45; }

.note-error-text {
    font-size: 13px;
    font-weight: 500;
    color: #ff9aa6;
    text-align: center;
    min-height: 18px;
}

.note-primary-btn,
.note-secondary-btn,
.note-danger-btn {
    padding: 10px 14px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
}

.note-primary-btn {
    width: 100%;
    padding: 11px 16px;
    font-size: 14px;
    background: var(--equal-fill);
    box-shadow: var(--glass-shadow), var(--equal-glow);
}

.friends-add-row .note-primary-btn {
    width: auto;
    padding: 10px 16px;
}

.note-secondary-btn { background: var(--card-surface); }
.note-danger-btn { background: rgba(220, 75, 90, 0.28); }

.note-primary-btn:hover,
.note-secondary-btn:hover,
.note-danger-btn:hover { transform: translateY(-2px); }

.note-primary-btn:active,
.note-secondary-btn:active,
.note-danger-btn:active { transform: scale(0.95); transition-duration: 0.1s; }

.notes-vault { width: 100%; display: flex; flex-direction: column; gap: 12px; }
.notes-top-actions { width: 100%; display: flex; gap: 8px; justify-content: space-between; }
.notes-top-actions button { flex: 1; padding: 9px 10px; font-size: 13px; }

.note-composer {
    width: 100%;
    padding: 14px;
    border-radius: 24px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    display: flex;
    flex-direction: column;
    gap: 10px;
}

.notes-list {
    width: 100%;
    max-height: 250px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding-right: 2px;
}

.note-item {
    width: 100%;
    padding: 12px 14px;
    border-radius: 20px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    display: flex;
    flex-direction: column;
    gap: 6px;
    animation: itemFadeIn 0.32s var(--ease-smooth);
}

.note-item-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.note-item-title { font-size: 15px; font-weight: 600; color: var(--ink-strong); word-break: break-word; }

.note-delete-btn {
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid var(--glass-border);
    background: rgba(255, 255, 255, 0.22);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    flex-shrink: 0;
}

.note-delete-btn:hover { background: rgba(225, 75, 90, 0.35); transform: translateY(-1px); }
.note-delete-btn:active { transform: scale(0.93); transition-duration: 0.1s; }
.note-item-text { font-size: 14px; line-height: 1.45; color: var(--ink); white-space: pre-wrap; word-break: break-word; }
.note-item-date { font-size: 11px; opacity: 0.75; color: var(--ink); }
.notes-empty { text-align: center; font-size: 13px; opacity: 0.8; padding: 14px 8px; }

.theme-section-row { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.theme-section-label {
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.4px;
    text-transform: uppercase;
    color: var(--ink);
    text-align: left;
    width: 100%;
}

.theme-grid { width: 100%; display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }

.theme-option-btn {
    padding: 12px 11px;
    border-radius: 22px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    box-shadow: 0 6px 14px rgba(96, 136, 184, 0.12);
}

.theme-option-btn:hover:not(:disabled) { transform: translateY(-2px); background: var(--card-surface-hover); }
.theme-option-btn:active:not(:disabled) { transform: scale(0.95); transition-duration: 0.1s; }
.theme-option-btn.active {
    background: var(--equal-fill);
    border-color: rgba(255, 255, 255, 0.98);
    box-shadow: var(--glass-shadow), var(--equal-glow);
    font-weight: 600;
}

.favorite-tank-card {
    width: 100%;
    padding: 15px 16px;
    border-radius: 26px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    display: flex;
    flex-direction: column;
    gap: 10px;
    box-shadow: 0 8px 18px rgba(72, 112, 154, 0.14);
}

.favorite-tank-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.favorite-tank-title { font-size: 16px; font-weight: 600; color: var(--ink-strong); }
.favorite-slots-pill {
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 700;
    border: 1px solid var(--glass-border);
    background: rgba(255, 255, 255, 0.72);
    color: var(--ink-strong);
    white-space: nowrap;
}

.favorite-tank-desc { font-size: 13px; line-height: 1.4; color: var(--ink); }

.favorite-tank-actions { display: flex; gap: 10px; }
.claim-tank-btn {
    flex: 1;
    padding: 12px 14px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    background: var(--equal-fill);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
    box-shadow: var(--glass-shadow), var(--equal-glow);
}

.claim-tank-btn:hover:not(:disabled) { transform: translateY(-2px); }
.claim-tank-btn:active:not(:disabled) { transform: scale(0.95); transition-duration: 0.1s; }
.claim-tank-btn:disabled { opacity: 0.55; cursor: not-allowed; box-shadow: none; }

.replay-tanks-btn {
    padding: 12px 14px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
}

.replay-tanks-btn:hover { transform: translateY(-2px); background: var(--card-surface-hover); }
.replay-tanks-btn:active { transform: scale(0.94); transition-duration: 0.1s; }

.theme-swatch {
    width: 17px;
    height: 17px;
    border-radius: 50%;
    border: 1.5px solid rgba(255, 255, 255, 0.9);
    flex-shrink: 0;
}

.theme-swatch.dark { background: linear-gradient(135deg, #1b2436, #3d5278); }
.theme-swatch.light { background: linear-gradient(135deg, #ffffff, #dce7f7); }
.theme-swatch.purple { background: linear-gradient(135deg, #b88cff, #7f53c9); }
.theme-swatch.blue { background: linear-gradient(135deg, #7cc0ff, #3e82d6); }
.theme-swatch.emerald { background: linear-gradient(135deg, #7ee2b4, #2d8f66); }
.theme-swatch.sunset { background: linear-gradient(135deg, #ffb496, #e06a48); }
.theme-swatch.lavender { background: linear-gradient(135deg, #dfd4fc, #9c88db); }
.theme-swatch.amber { background: linear-gradient(135deg, #ffe082, #e09f1f); }
.theme-swatch.flowers { background: linear-gradient(135deg, #ff9ec4, #ffd4e5 55%, #9de2b8); }
.theme-swatch.christmas { background: linear-gradient(135deg, #d93848, #288c5c 62%, #ffd475); }
.theme-swatch.neon { background: linear-gradient(135deg, #38bdf8, #a855f7 55%, #ec4899); }
.theme-swatch.frost { background: linear-gradient(135deg, #e0f7ff, #7dd3fc 60%, #38bdf8); }
.theme-swatch.school { background: linear-gradient(135deg, #fff4cf, #e8bf79 55%, #8ab3d2); }
.theme-swatch.space { background: linear-gradient(135deg, #111735, #6b63c9 55%, #39a8c9); }

.snow-toggle-row { width: 100%; display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }

.timer-circle-display {
    width: 204px;
    height: 204px;
    border-radius: 50%;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    box-shadow: var(--glass-shadow), 0 0 28px rgba(130, 184, 252, 0.35);
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 6px;
    transition: transform 0.35s var(--ease-spring), box-shadow 0.4s var(--ease-smooth), background 0.4s var(--ease-smooth);
}

.timer-circle-display.is-running {
    box-shadow: var(--glass-shadow), 0 0 36px rgba(130, 200, 255, 0.55);
}

.timer-big-readout { font-size: 46px; font-weight: 300; color: var(--ink-strong); letter-spacing: -1px; font-variant-numeric: tabular-nums; }
.timer-status-text { font-size: 13px; color: var(--ink); opacity: 0.9; }
.timer-presets { display: flex; gap: 10px; flex-wrap: wrap; justify-content: center; }

.preset-btn {
    padding: 8px 14px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
}

.preset-btn:hover { transform: translateY(-2px); background: var(--card-surface-hover); }
.preset-btn:active { transform: scale(0.94); transition-duration: 0.1s; }

.timer-custom-row { display: flex; align-items: center; gap: 10px; font-size: 15px; color: var(--ink-strong); }
.timer-custom-row input {
    width: 82px;
    padding: 8px 12px;
    border-radius: 16px;
    border: 1.5px solid var(--glass-border);
    background: var(--card-surface);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 16px;
    text-align: center;
    outline: none;
    transition: box-shadow 0.25s var(--ease-smooth), background 0.25s var(--ease-smooth);
}

.timer-custom-row input:focus {
    box-shadow: 0 0 0 3px rgba(130, 184, 252, 0.28);
}

.timer-action-row { width: 100%; display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }

.timer-action-btn {
    padding: 13px 10px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    background: var(--glass-fill);
    color: var(--ink-strong);
    font-family: inherit;
    font-size: 16px;
    font-weight: 500;
    cursor: pointer;
    box-shadow: var(--glass-shadow);
}

.timer-action-btn.primary { background: var(--equal-fill); box-shadow: var(--glass-shadow), var(--equal-glow); }
.timer-action-btn:hover { transform: translateY(-2px); }
.timer-action-btn:active { transform: scale(0.94); transition-duration: 0.1s; }

.flying-snow {
    position: fixed;
    z-index: 30;
    pointer-events: none;
    border-radius: 50%;
    background: radial-gradient(circle at 30% 25%, #ffffff 0%, #eef7ff 75%, #cfe5ff 100%);
    box-shadow: 0 0 7px rgba(255, 255, 255, 0.95);
    animation: snow-fly var(--duration, 1.5s) cubic-bezier(0.2, 0.6, 0.35, 1) forwards;
    will-change: transform, opacity;
}

@keyframes snow-fly {
    0% { opacity: 0; transform: translate3d(0, 0, 0) scale(0.5); }
    15% { opacity: 1; }
    100% { opacity: 0.9; transform: translate3d(var(--drift), var(--fall), 0) rotate(var(--spin, 200deg)) scale(0.8); }
}

.ground { position: fixed; left: 0; right: 0; bottom: 0; height: 90px; pointer-events: none; z-index: 1; transition: opacity 0.4s var(--ease-smooth); }
.snow-pile {
    position: absolute;
    bottom: -18px;
    left: 50%;
    transform: translate3d(-50%, 0, 0);
    width: min(760px, 110vw);
    height: 54px;
    border-radius: 50% 50% 0 0;
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.92) 0%, rgba(235, 246, 255, 0.72) 55%, rgba(196, 224, 255, 0.35) 100%);
    box-shadow: 0 -6px 24px rgba(255, 255, 255, 0.85);
    transition: height 0.55s var(--ease-smooth);
}

.bottom-dock {
    width: 100%;
    max-width: 500px;
    margin: 22px auto 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    position: relative;
    z-index: 10;
}

.dock-arrow {
    position: relative;
    width: 44px;
    height: 50px;
    border-radius: 50%;
    border: 1.5px solid var(--glass-border);
    background: var(--glass-fill);
    backdrop-filter: blur(22px) saturate(150%);
    -webkit-backdrop-filter: blur(22px) saturate(150%);
    color: var(--ink);
    font-size: 21px;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow: var(--glass-shadow);
    flex-shrink: 0;
}

.dock-arrow:hover { transform: translateY(-2px) scale(1.05); }
.dock-arrow:active { transform: scale(0.91); transition-duration: 0.1s; }

.dock-pill {
    flex: 1;
    min-width: 0;
    height: 50px;
    padding: 0 9px;
    border-radius: 999px;
    border: 1.5px solid var(--glass-border);
    background: var(--glass-fill);
    backdrop-filter: blur(24px) saturate(155%);
    -webkit-backdrop-filter: blur(24px) saturate(155%);
    color: var(--ink);
    font-family: inherit;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    box-shadow: var(--glass-shadow);
    white-space: nowrap;
}

.dock-pill.active-page {
    background: var(--equal-fill);
    box-shadow: var(--glass-shadow), var(--equal-glow);
    color: var(--ink-strong);
}

.dock-pill svg { width: 16px; height: 16px; fill: currentColor; flex-shrink: 0; }
.dock-pill:hover { transform: translateY(-2px); }
.dock-pill:active { transform: scale(0.95); transition-duration: 0.1s; }

@media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.08ms !important;
    }
}

@media (max-width: 460px) {
    body { padding: 16px 14px 32px; }
    .corner-add-friend-btn { top: 12px; right: 12px; padding: 7px 12px; font-size: 12px; }
    .glass-title { padding: 16px 32px; margin-top: 26px; margin-bottom: 10px; }
    .glass-title h1 { font-size: 30px; }
    .pages-wrap, .bottom-dock { max-width: 380px; }
    .page-view { gap: 14px; }
    .buttons { gap: 12px; }
    .bottom-dock { margin-top: 16px; gap: 5px; }
    .dock-arrow { width: 38px; height: 44px; font-size: 18px; }
    .dock-pill { height: 44px; padding: 0 6px; font-size: 11.5px; }
    .display { min-height: 128px; border-radius: 30px; }
    .display-value { font-size: 60px; }
    .display-value.is-error { font-size: 38px; }
    .power-btn { width: 34px; height: 34px; font-size: 16px; top: 12px; left: 12px; }
    button.calc-btn { font-size: 32px; }
    button.calc-btn.op { font-size: 34px; }
    .timer-circle-display { width: 184px; height: 184px; }
    .timer-big-readout { font-size: 40px; }
    .pin-keypad { max-width: 224px; gap: 9px; }
    .pin-key-btn { font-size: 22px; }
    .big-tank-slide { height: 240px; max-width: 92vw; }
    .christmas-snowman { width: 105px; bottom: 20px; right: 8px; }
    .flower-blossom { width: 72px; }
    .flower-blossom.bottom-left { width: 84px; }
}


@keyframes button-gentle-sway {
    0%, 100% { transform: translateY(0) rotate(0deg); }
    25% { transform: translateY(-1px) rotate(-.35deg); }
    50% { transform: translateY(0) rotate(.25deg); }
    75% { transform: translateY(-.6px) rotate(-.2deg); }
}

/* ===== TimLuck · iOS-inspired Liquid Glass refresh =====
   Все цвета берутся из переменных активной темы, поэтому палитры тем сохраняются. */
:root {
    --ios-glass-highlight: rgba(255,255,255,.62);
    --ios-glass-shadow: 0 10px 28px rgba(20,35,60,.13), inset 0 1px 0 rgba(255,255,255,.72);
}
body {
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
}
button, input, textarea, select {
    font-family: inherit;
}
button {
    animation: button-gentle-sway 5.2s ease-in-out infinite;
    border-radius: 18px;
    border-color: color-mix(in srgb, var(--glass-border) 78%, var(--ink) 22%);
    -webkit-backdrop-filter: blur(22px) saturate(175%);
    backdrop-filter: blur(22px) saturate(175%);
    box-shadow: var(--ios-glass-shadow, var(--ios-glass-shadow));
    transform: translateZ(0);
    touch-action: manipulation;
}
button:hover:not(:disabled) {
    animation-play-state: paused;
    filter: brightness(1.045) saturate(1.08);
}
button:active:not(:disabled) {
    animation-play-state: paused;
    transform: scale(.955);
    filter: brightness(.98) saturate(1.12);
}
button:focus-visible, input:focus-visible, textarea:focus-visible, select:focus-visible {
    outline: 3px solid color-mix(in srgb, var(--ink-strong) 48%, transparent);
    outline-offset: 3px;
}
.calc-shell, .calculator, .page-card, .themes-page-card,
.profile-card, .settings-card, .timer-card, .notes-card {
    -webkit-backdrop-filter: blur(28px) saturate(165%);
    backdrop-filter: blur(28px) saturate(165%);
}
button.calc-btn {
    animation: button-gentle-sway 5.2s ease-in-out infinite;
    border-width: 1px;
    border-style: solid;
    border-color: color-mix(in srgb, var(--glass-border) 72%, var(--ink) 28%);
    background:
        linear-gradient(145deg, rgba(255,255,255,.32), transparent 58%),
        var(--glass-fill);
    box-shadow:
        0 9px 22px rgba(30,55,90,.13),
        inset 0 1.5px 0 rgba(255,255,255,.78),
        inset 0 -3px 8px rgba(30,55,90,.08);
    transition:
        transform .32s cubic-bezier(.2,1.45,.35,1),
        box-shadow .32s ease,
        filter .25s ease,
        background .3s ease;
}
button.calc-btn:hover {
    transform: translateY(-3px) scale(1.025);
    box-shadow:
        0 15px 30px rgba(30,55,90,.18),
        0 0 0 1px rgba(255,255,255,.32),
        inset 0 1.5px 0 rgba(255,255,255,.9);
}
button.calc-btn:active, button.calc-btn.is-pressed {
    transform: scale(.91);
    box-shadow:
        0 4px 10px rgba(30,55,90,.13),
        inset 0 3px 9px rgba(20,35,60,.13),
        inset 0 1px 0 rgba(255,255,255,.58);
}
button.calc-btn.equal {
    background:
        linear-gradient(145deg, rgba(255,255,255,.35), transparent 58%),
        var(--equal-fill);
    box-shadow: var(--glass-shadow), var(--equal-glow), inset 0 1px 0 rgba(255,255,255,.8);
}
button.calc-btn .snow-cap {
    height: 22px;
    top: -7px;
    filter: drop-shadow(0 3px 3px rgba(120,155,190,.22));
}
.theme-option-btn, .timer-action-btn, .dock-btn, .back-calc-btn,
.corner-add-friend-btn, .disclaimer-btn, .auth-skip-btn {
    box-shadow: 0 8px 20px rgba(25,45,75,.12), inset 0 1px 0 rgba(255,255,255,.68);
}
@media (prefers-reduced-motion: reduce) {
    button, button.calc-btn { transition-duration: .01ms !important; animation: none !important; }
}


/* Универсальная анимация нажатия для всех кнопок, включая динамические. */
@keyframes button-tap-feedback {
    0% { transform: scale(1) translateY(0); }
    28% { transform: scale(.94) translateY(1px); }
    58% { transform: scale(1.025) translateY(-1px); }
    82% { transform: scale(.992) translateY(0); }
    100% { transform: scale(1) translateY(0); }
}
button.button-tapped {
    animation: button-tap-feedback .78s cubic-bezier(.22,.75,.28,1) both !important;
    filter: brightness(1.08) saturate(1.16);
}
button:disabled.button-tapped { animation: none !important; }
@media (prefers-reduced-motion: reduce) {
    button.button-tapped { animation-duration: .01ms !important; }
}


/* Более выразительная типографика и плотные, чёткие цифры */
body {
    font-family: "Avenir Next", "SF Pro Rounded", "Nunito", -apple-system,
        BlinkMacSystemFont, "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
    font-feature-settings: "kern" 1, "liga" 1;
}
button, input, textarea, select {
    font-family: inherit;
}
.display-value {
    font-family: "SF Pro Rounded", "Avenir Next", "Nunito", -apple-system, sans-serif;
    font-weight: 750 !important;
    letter-spacing: -1.35px;
    font-variant-numeric: lining-nums tabular-nums;
    text-shadow: 0 1px 0 rgba(255,255,255,.16);
}
button.calc-btn {
    font-family: "SF Pro Rounded", "Avenir Next", "Nunito", -apple-system, sans-serif;
    font-weight: 700;
    font-variant-numeric: lining-nums tabular-nums;
}
button.calc-btn .press-fx {
    font-weight: 700;
}
.timer-big-readout {
    font-family: "SF Pro Rounded", "Avenir Next", "Nunito", -apple-system, sans-serif;
    font-weight: 750 !important;
    letter-spacing: -1.1px;
    font-variant-numeric: lining-nums tabular-nums;
}
input, .preset-btn, .timer-action-btn {
    font-variant-numeric: lining-nums tabular-nums;
}


/* Уведомления */
.notifications-wrap { position: fixed; top: 16px; right: 150px; z-index: 35; }
.notifications-bell { position: relative; width: 42px; height: 42px; border-radius: 50%; border: 1.5px solid var(--glass-border); background: var(--glass-fill); color: var(--ink-strong); box-shadow: var(--glass-shadow); backdrop-filter: blur(20px); cursor: pointer; font-size: 19px; }
.notifications-badge { position: absolute; top: -5px; right: -5px; min-width: 18px; height: 18px; padding: 0 4px; border-radius: 99px; background: #e5485d; color: white; font: 700 11px/18px Arial,sans-serif; }
.notifications-panel { position: absolute; top: 50px; right: 0; width: min(340px, calc(100vw - 28px)); max-height: 65vh; overflow-y: auto; padding: 14px; border: 1.5px solid var(--glass-border); border-radius: 22px; background: var(--glass-fill); color: var(--ink-strong); box-shadow: var(--glass-shadow), 0 16px 36px rgba(20,35,55,.22); backdrop-filter: blur(24px); }
.notifications-panel.hidden { display:none; }
.notifications-heading { font-weight: 750; margin: 2px 4px 12px; }
.notification-item { padding: 11px; margin: 8px 0; border-radius: 15px; background: var(--card-surface); border: 1px solid var(--glass-border); font-size: 13px; line-height: 1.4; }
.notification-actions { display:flex; gap:8px; margin-top:9px; }
.notification-actions button { border:0; border-radius:99px; padding:7px 12px; cursor:pointer; font-weight:650; color:var(--ink-strong); background:var(--equal-fill); }
.notification-actions button.reject { background:var(--card-surface-hover); }
.notifications-empty { padding:18px 8px; text-align:center; opacity:.75; font-size:14px; }
@media (max-width:520px) { .notifications-wrap { top: 12px; right: 112px; } .notifications-bell { width:38px;height:38px; } }


body.theme-forest {
    --bg-main: radial-gradient(circle at 18% 18%, #e7f2d5 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #b8d7a0 0%, transparent 48%),
               linear-gradient(145deg, #b8d7a0 0%, #e7f2d5 100%);
    --ink: #315b3b; --ink-strong: #315b3b;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #b8d7a0, #e7f2d5);
    --equal-glow: 0 0 26px #b8d7a088;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-ocean {
    --bg-main: radial-gradient(circle at 18% 18%, #d9f5ff 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #79c9e8 0%, transparent 48%),
               linear-gradient(145deg, #79c9e8 0%, #d9f5ff 100%);
    --ink: #15516c; --ink-strong: #15516c;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #79c9e8, #d9f5ff);
    --equal-glow: 0 0 26px #79c9e888;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-autumn {
    --bg-main: radial-gradient(circle at 18% 18%, #f8dfb6 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #e7a45f 0%, transparent 48%),
               linear-gradient(145deg, #e7a45f 0%, #f8dfb6 100%);
    --ink: #70401f; --ink-strong: #70401f;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #e7a45f, #f8dfb6);
    --equal-glow: 0 0 26px #e7a45f88;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-spring {
    --bg-main: radial-gradient(circle at 18% 18%, #e3f5d9 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #f3b9c9 0%, transparent 48%),
               linear-gradient(145deg, #f3b9c9 0%, #e3f5d9 100%);
    --ink: #68465a; --ink-strong: #68465a;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #f3b9c9, #e3f5d9);
    --equal-glow: 0 0 26px #f3b9c988;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-tropical {
    --bg-main: radial-gradient(circle at 18% 18%, #c5f4c8 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #66d6a0 0%, transparent 48%),
               linear-gradient(145deg, #66d6a0 0%, #c5f4c8 100%);
    --ink: #15583c; --ink-strong: #15583c;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #66d6a0, #c5f4c8);
    --equal-glow: 0 0 26px #66d6a088;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-aurora {
    --bg-main: radial-gradient(circle at 18% 18%, #172b55 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #7d8ee8 0%, transparent 48%),
               linear-gradient(145deg, #7d8ee8 0%, #172b55 100%);
    --ink: #e0f7ff; --ink-strong: #e0f7ff;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #7d8ee8, #172b55);
    --equal-glow: 0 0 26px #7d8ee888;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-desert {
    --bg-main: radial-gradient(circle at 18% 18%, #fae7bd 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #edc17d 0%, transparent 48%),
               linear-gradient(145deg, #edc17d 0%, #fae7bd 100%);
    --ink: #754b27; --ink-strong: #754b27;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #edc17d, #fae7bd);
    --equal-glow: 0 0 26px #edc17d88;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-mountain {
    --bg-main: radial-gradient(circle at 18% 18%, #e8f2f7 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #a9c9df 0%, transparent 48%),
               linear-gradient(145deg, #a9c9df 0%, #e8f2f7 100%);
    --ink: #34556b; --ink-strong: #34556b;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #a9c9df, #e8f2f7);
    --equal-glow: 0 0 26px #a9c9df88;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-underwater {
    --bg-main: radial-gradient(circle at 18% 18%, #b8f0e9 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #39aeb4 0%, transparent 48%),
               linear-gradient(145deg, #39aeb4 0%, #b8f0e9 100%);
    --ink: #124f58; --ink-strong: #124f58;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #39aeb4, #b8f0e9);
    --equal-glow: 0 0 26px #39aeb488;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-volcano {
    --bg-main: radial-gradient(circle at 18% 18%, #3b2028 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #e77b52 0%, transparent 48%),
               linear-gradient(145deg, #e77b52 0%, #3b2028 100%);
    --ink: #ffe0b0; --ink-strong: #ffe0b0;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #e77b52, #3b2028);
    --equal-glow: 0 0 26px #e77b5288;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-meadow {
    --bg-main: radial-gradient(circle at 18% 18%, #f5f2c5 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #c6df83 0%, transparent 48%),
               linear-gradient(145deg, #c6df83 0%, #f5f2c5 100%);
    --ink: #53652c; --ink-strong: #53652c;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #c6df83, #f5f2c5);
    --equal-glow: 0 0 26px #c6df8388;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}
body.theme-cherry {
    --bg-main: radial-gradient(circle at 18% 18%, #fff0f6 0%, transparent 42%),
               radial-gradient(circle at 82% 30%, #f2b8d2 0%, transparent 48%),
               linear-gradient(145deg, #f2b8d2 0%, #fff0f6 100%);
    --ink: #75445f; --ink-strong: #75445f;
    --glass-fill: linear-gradient(155deg, rgba(255,255,255,.72), rgba(255,255,255,.34));
    --glass-border: rgba(255,255,255,.86);
    --glass-shadow: 0 14px 28px rgba(30,60,70,.16), inset 0 2px 6px rgba(255,255,255,.8);
    --equal-fill: linear-gradient(145deg, #f2b8d2, #fff0f6);
    --equal-glow: 0 0 26px #f2b8d288;
    --card-surface: rgba(255,255,255,.55);
    --card-surface-hover: rgba(255,255,255,.78);
}

/* У каждой природной темы — собственная мини-сцена и отдельная анимация */
.nature-stage {
    position: fixed; inset: 0; z-index: 1; pointer-events: none;
    overflow: hidden; opacity: 0; visibility: hidden;
    transition: opacity .65s ease, visibility .65s ease;
}
body.theme-forest .nature-stage, body.theme-ocean .nature-stage,
body.theme-autumn .nature-stage, body.theme-spring .nature-stage,
body.theme-tropical .nature-stage, body.theme-aurora .nature-stage,
body.theme-desert .nature-stage, body.theme-mountain .nature-stage,
body.theme-underwater .nature-stage, body.theme-volcano .nature-stage,
body.theme-meadow .nature-stage, body.theme-cherry .nature-stage {
    opacity: 1; visibility: visible;
}
.scene-art {
    position: absolute; left: 0; right: 0; bottom: 0;
    width: 100%; height: min(66vh, 660px); min-height: 330px;
    opacity: 0; visibility: hidden; transform: translateY(18px);
    transition: opacity .7s ease, transform .9s ease, visibility .7s ease;
}
.scene-art svg { display: block; width: 100%; height: 100%; overflow: visible; }
body.theme-forest .scene-forest, body.theme-ocean .scene-ocean,
body.theme-autumn .scene-autumn, body.theme-spring .scene-spring,
body.theme-tropical .scene-tropical, body.theme-aurora .scene-aurora,
body.theme-desert .scene-desert, body.theme-mountain .scene-mountain,
body.theme-underwater .scene-underwater, body.theme-volcano .scene-volcano,
body.theme-meadow .scene-meadow, body.theme-cherry .scene-cherry {
    opacity: 1; visibility: visible; transform: translateY(0);
}
.scene-float {
    position: absolute; z-index: 2; display: block; user-select: none;
    filter: drop-shadow(0 5px 8px rgba(20,35,30,.18));
    will-change: transform;
}
.scene-butterfly { font-size: clamp(25px, 3.2vw, 43px); animation: butterfly-glide 13s ease-in-out infinite; }
.scene-butterfly.b1 { top: 34%; left: 5%; animation-delay: -3s; }
.scene-butterfly.b2 { top: 56%; right: 8%; font-size: clamp(20px,2.7vw,35px); animation-delay: -8s; }
.scene-butterfly.b3 { top: 22%; left: 43%; font-size: 25px; animation-delay: -5s; }
@keyframes butterfly-glide {
    0%,100% { transform: translate(0,0) rotate(-12deg) scale(.92); }
    24% { transform: translate(48px,-32px) rotate(13deg) scale(1.05); }
    52% { transform: translate(105px,12px) rotate(-8deg) scale(.96); }
    78% { transform: translate(45px,42px) rotate(17deg) scale(1.08); }
}
.scene-leaf { font-size: clamp(25px,3vw,42px); animation: leaf-fall 10s linear infinite; }
.scene-leaf.l1 { left: 13%; top: -8%; animation-delay: -2s; }
.scene-leaf.l2 { left: 49%; top: -12%; animation-delay: -6s; }
.scene-leaf.l3 { right: 13%; top: -15%; animation-delay: -4s; }
.scene-leaf.l4 { right: 34%; top: -10%; animation-delay: -8s; }
@keyframes leaf-fall {
    0% { transform: translate3d(0,-8vh,0) rotate(0); opacity: 0; }
    12% { opacity: .95; }
    55% { transform: translate3d(55px,52vh,0) rotate(230deg); }
    100% { transform: translate3d(-28px,112vh,0) rotate(560deg); opacity: .15; }
}
.scene-fish { font-size: clamp(29px,3.8vw,52px); animation: fish-swim 17s linear infinite; }
.scene-fish.f1 { top: 41%; left: -9%; }
.scene-fish.f2 { top: 60%; right: -9%; animation-name: fish-swim-back; animation-duration: 21s; animation-delay: -8s; }
.scene-fish.f3 { top: 28%; left: -12%; font-size: 27px; animation-duration: 24s; animation-delay: -13s; }
@keyframes fish-swim { 0% { transform: translateX(-8vw) scaleX(1); } 100% { transform: translateX(118vw) scaleX(1); } }
@keyframes fish-swim-back { 0% { transform: translateX(8vw) scaleX(-1); } 100% { transform: translateX(-118vw) scaleX(-1); } }
.scene-bubble { width: 13px; height: 13px; border: 2px solid rgba(255,255,255,.72); border-radius: 50%; box-shadow: inset 2px 2px 4px rgba(255,255,255,.5); animation: bubble-rise 8s linear infinite; }
.scene-bubble.q1 { left: 17%; bottom: -5%; }
.scene-bubble.q2 { left: 68%; bottom: -8%; width: 21px; height: 21px; animation-delay: -4s; }
.scene-bubble.q3 { left: 84%; bottom: -7%; width: 9px; height: 9px; animation-delay: -6s; }
@keyframes bubble-rise { 0% { transform: translateY(0) translateX(0); opacity: 0; } 15% { opacity: .8; } 80% { opacity: .65; } 100% { transform: translateY(-110vh) translateX(32px); opacity: 0; } }
.scene-bird { font-size: clamp(27px,3.2vw,42px); animation: bird-soar 16s ease-in-out infinite; }
.scene-bird.r1 { top: 18%; left: -7%; }
.scene-bird.r2 { top: 32%; right: -8%; animation-delay: -8s; }
@keyframes bird-soar { 0% { transform: translateX(-6vw) translateY(0) rotate(-5deg); } 50% { transform: translateX(52vw) translateY(-24px) rotate(4deg); } 100% { transform: translateX(112vw) translateY(5px) rotate(-3deg); } }
.scene-petal { color: #ffd2e4; font-size: clamp(21px,2.6vw,36px); animation: petal-drift 12s linear infinite; }
.scene-petal.p1 { left: 10%; top: -8%; animation-delay: -3s; }
.scene-petal.p2 { left: 57%; top: -12%; animation-delay: -8s; }
.scene-petal.p3 { right: 12%; top: -10%; animation-delay: -5s; }
@keyframes petal-drift { 0% { transform: translate(0,-5vh) rotate(0); opacity: 0; } 15% { opacity: .9; } 60% { transform: translate(-45px,58vh) rotate(220deg); } 100% { transform: translate(35px,112vh) rotate(500deg); opacity: 0; } }
.scene-glow { position:absolute; width: 9px; height:9px; border-radius:50%; background:#fff6b0; box-shadow:0 0 10px 4px rgba(255,239,142,.7); animation: glow-pulse 3s ease-in-out infinite; }
.scene-glow.g1 { left: 17%; top: 36%; } .scene-glow.g2 { left: 76%; top: 48%; animation-delay:-1s; }
.scene-glow.g3 { left: 56%; top: 23%; animation-delay:-2s; }
@keyframes glow-pulse { 0%,100% { opacity:.25; transform:scale(.7); } 50% { opacity:1; transform:scale(1.5); } }
.scene-cloud { position:absolute; font-size:clamp(42px,7vw,86px); opacity:.55; animation: cloud-drift 27s linear infinite; }
.scene-cloud.c1 { top:14%; left:-13%; } .scene-cloud.c2 { top:28%; right:-15%; animation-delay:-14s; }
@keyframes cloud-drift { from { transform:translateX(-4vw); } to { transform:translateX(120vw); } }
.scene-aurora-ribbon { fill:none; stroke-linecap:round; stroke-width:34; opacity:.42; stroke-dasharray: 24 12; animation: aurora-wave 12s ease-in-out infinite alternate; }
@keyframes aurora-wave { from { transform:translateY(-8px) skewX(-5deg); opacity:.22; } to { transform:translateY(17px) skewX(5deg); opacity:.72; } }
.scene-ember { color:#ffd16b; font-size:clamp(16px,2vw,25px); text-shadow:0 0 14px #ff692e; animation: ember-rise 6s ease-out infinite; }
.scene-ember.e1 { left:40%; bottom:12%; } .scene-ember.e2 { left:62%; bottom:9%; animation-delay:-2s; } .scene-ember.e3 { left:53%; bottom:17%; animation-delay:-4s; }
@keyframes ember-rise { 0% { transform:translate(0,0) scale(.5); opacity:0; } 15% {opacity:1;} 100% { transform:translate(45px,-58vh) scale(1.25) rotate(90deg); opacity:0; } }
.scene-heat { position:absolute; left:0; right:0; bottom:12%; height:20%; opacity:.22; background:repeating-linear-gradient(175deg, transparent 0 22px, rgba(255,255,255,.5) 23px 25px, transparent 26px 48px); filter:blur(5px); animation: heat-shimmer 4s ease-in-out infinite alternate; }
@keyframes heat-shimmer { from { transform:skewY(-1deg) translateX(-10px); } to { transform:skewY(1deg) translateX(12px); } }
@media (prefers-reduced-motion: reduce) {
    .scene-float, .scene-art *, .scene-heat { animation-duration: 30s !important; }
}



.profile-ban-status {
    display: none;
    width: fit-content;
    max-width: 100%;
    margin-top: 8px;
    padding: 8px 12px;
    border-radius: 12px;
    font-size: 13px;
    font-weight: 800;
    line-height: 1.4;
    color: #842626;
    background: rgba(255, 218, 218, .82);
    border: 1px solid rgba(202, 74, 74, .36);
}
.profile-ban-status.is-temporary {
    color: #76500b;
    background: rgba(255, 238, 193, .88);
    border-color: rgba(193, 139, 34, .4);
}
.profile-ban-status.is-permanent { display: block; }
.profile-ban-status.is-temporary { display: block; }



/* ===== Универсальная плавная анимация всех кнопок =====
   Общая система работает и для кнопок, созданных динамически. */
@keyframes timluck-button-spring {
    0%   { transform: translateY(0) scale(1); }
    34%  { transform: translateY(1px) scale(.955); }
    66%  { transform: translateY(-2px) scale(1.025); }
    84%  { transform: translateY(0) scale(.992); }
    100% { transform: translateY(0) scale(1); }
}
@keyframes timluck-button-focus-glow {
    0%, 100% { box-shadow: 0 0 0 3px color-mix(in srgb, var(--ink-strong) 18%, transparent); }
    50% { box-shadow: 0 0 0 5px color-mix(in srgb, var(--ink-strong) 10%, transparent); }
}
button {
    animation: none !important;
    transform-origin: center;
    transition:
        transform 320ms cubic-bezier(.2, .85, .25, 1.22),
        filter 260ms ease,
        box-shadow 320ms ease,
        background-color 280ms ease,
        border-color 280ms ease,
        color 220ms ease,
        opacity 220ms ease;
    -webkit-tap-highlight-color: transparent;
    backface-visibility: hidden;
}
@media (hover: hover) and (pointer: fine) {
    button:hover:not(:disabled) {
        transform: translateY(-2px) scale(1.018);
        filter: brightness(1.045) saturate(1.07);
    }
}
button:active:not(:disabled) {
    transform: translateY(1px) scale(.965);
    filter: brightness(.98) saturate(1.08);
    transition-duration: 90ms;
}
button.button-tapped:not(:disabled) {
    animation: timluck-button-spring 540ms cubic-bezier(.2, .8, .25, 1) both !important;
    filter: brightness(1.055) saturate(1.12);
}
button:focus-visible {
    animation: timluck-button-focus-glow 1.8s ease-in-out infinite;
}
button:disabled {
    cursor: not-allowed;
    filter: saturate(.72);
    transition: opacity 180ms ease, filter 180ms ease;
}
@media (prefers-reduced-motion: reduce) {
    button,
    button:hover:not(:disabled),
    button:active:not(:disabled),
    button.button-tapped,
    button:focus-visible {
        animation: none !important;
        transition: none !important;
        transform: none !important;
    }
}

</style>
</head>

<body class="theme-christmas">

<div class="notifications-wrap" id="notifications-wrap">
    <button class="notifications-bell" id="notifications-bell" type="button" aria-label="Уведомления" onclick="toggleNotifications()">🔔<span class="notifications-badge" id="notifications-badge" style="display:none">0</span></button>
    <div class="notifications-panel hidden" id="notifications-panel"><div class="notifications-heading" id="notifications-heading">Уведомления</div><div id="notifications-list"></div></div>
</div>
<button class="corner-add-friend-btn" id="corner-friends-btn" type="button" onclick="openFriendsPage()">
    + <span id="corner-friends-label">Друзья</span>
</button>

<div class="modal-overlay auth-layer hidden" id="friend-profile-modal" role="dialog" aria-modal="true" aria-labelledby="friend-modal-heading">
    <div class="disclaimer-card friend-profile-modal-card">
        <div class="friend-profile-top">
            <h2 id="friend-modal-heading">Профиль друга</h2>
            <button class="back-calc-btn" id="friend-modal-close-btn" type="button" onclick="closeFriendProfileModal()">✕</button>
        </div>

        <div class="profile-showcase">
            <div class="profile-banner-wrap">
                <img class="profile-banner-img" id="friend-modal-banner-img" alt="">
                <span class="profile-banner-placeholder" id="friend-modal-banner-ph">Баннер профиля</span>
            </div>

            <div class="profile-identity-bar">
                <div class="profile-avatar-tag-row">
                    <div class="avatar-circle" id="friend-modal-avatar">?</div>
                    <span class="role-oval-badge newcomer-badge" id="friend-modal-role">Новичок</span>
                </div>

                <div class="profile-meta">
                    <div class="profile-name" id="friend-modal-nick">Пользователь</div>
                    <div class="profile-username-line" id="friend-modal-username">@user</div>
                    <div class="profile-sub" id="friend-modal-friends-count">👥 Друзья: 0</div>
                </div>

                <div class="profile-actions">
                    <button class="note-danger-btn" id="friend-modal-remove-btn" type="button">Удалить из друзей</button>
                </div>
            </div>
        </div>
    </div>
</div>

<div class="modal-overlay auth-layer hidden" id="auth-modal" role="dialog" aria-modal="true" aria-labelledby="auth-title">
    <div class="disclaimer-card">
        <span class="disclaimer-badge" id="auth-badge">👤 Аккаунт</span>
        <h2 id="auth-title">Вход или регистрация</h2>
        <p id="auth-subtitle">Введите почту, чтобы войти или создать новый аккаунт.</p>

        <div class="auth-mode-switch">
            <button class="auth-mode-btn active" id="mode-login-btn" type="button" onclick="setAuthMode('login')">Войти</button>
            <button class="auth-mode-btn" id="mode-register-btn" type="button" onclick="setAuthMode('register')">Регистрация</button>
        </div>

        <div class="auth-form-box" id="auth-step-email">
            <label class="auth-label" for="auth-email-input" id="auth-email-label">Электронная почта</label>
            <input class="auth-input" id="auth-email-input" type="email" autocomplete="email" placeholder="name@example.com">
            <div class="auth-error" id="auth-error-email"></div>
            <button class="disclaimer-btn" id="auth-next-btn" type="button" onclick="submitEmailStep()">Продолжить</button>
        </div>

        <div class="auth-form-box" id="auth-step-password" style="display: none;">
            <div class="auth-email-pill">
                <span id="auth-chosen-email"></span>
                <button class="auth-link-btn" id="auth-change-email-btn" type="button" onclick="backToEmailStep()">Изменить</button>
            </div>

            <label class="auth-label" for="auth-password-input" id="auth-password-label">Пароль</label>
            <input class="auth-input" id="auth-password-input" type="password" autocomplete="current-password" placeholder="Введите пароль">

            <div id="auth-confirm-wrap" style="display: none; flex-direction: column; gap: 8px;">
                <label class="auth-label" for="auth-password-confirm" id="auth-confirm-label">Повторите пароль</label>
                <input class="auth-input" id="auth-password-confirm" type="password" autocomplete="new-password" placeholder="Повторите пароль">
            </div>

            <div class="auth-error" id="auth-error-password"></div>
            <button class="disclaimer-btn" id="auth-submit-btn" type="button" onclick="submitPasswordStep()">Войти</button>
        </div>

        <button class="auth-skip-btn" id="auth-skip-btn" type="button" onclick="closeAuthModal()">Продолжить без входа</button>
    </div>
</div>

<div class="modal-overlay" id="disclaimer-modal" role="dialog" aria-modal="true" aria-labelledby="disclaimer-title">
    <div class="disclaimer-card">
        <span class="disclaimer-badge" id="disc-badge">🎄 Бета-тест 🎄</span>
        <h2 id="disclaimer-title">Дисклеймер</h2>
        <p id="disc-text-1">
            Этот сайт — бета-тест будущего приложения <strong>TimLuck</strong>. Возможны недочёты и сбои.
        </p>
        <p id="disc-text-2">
            Если найдёте много багов, напишите на почту:
            <br>
            <a class="disclaimer-email" href="mailto:wissarion0@gmail.com">wissarion0@gmail.com</a>
        </p>
        <button class="disclaimer-btn" id="disc-ok-btn" type="button" onclick="closeDisclaimer()">Понятно</button>
    </div>
</div>

<div class="modal-overlay auth-layer hidden" id="sixty-seven-modal" role="dialog" aria-modal="true" aria-labelledby="sixty-seven-title">
    <div class="disclaimer-card sixty-seven-card" id="sixty-seven-card">
        <span class="disclaimer-badge" id="sixty-seven-badge">⚠ Предупреждение</span>
        <h2 id="sixty-seven-title">Не пытайтесь получить 67</h2>
        <p id="sixty-seven-message">Это первое предупреждение. Пожалуйста, не повторяйте попытку специально получить результат 67.</p>
        <p id="sixty-seven-details">При повторении последует временная блокировка.</p>
        <button class="disclaimer-btn" id="sixty-seven-action-btn" type="button" onclick="handleSixtySevenNoticeAction()">Понятно</button>
    </div>
</div>

<div class="tank-backdrop-stage" id="tank-stage" aria-hidden="true">
    <img class="big-tank-slide" id="big-tank-img" src="/tank-asset" alt="">
</div>

<div class="flowers-stage" id="flowers-stage" aria-hidden="true">
    <svg class="flower-blossom top-left" id="flower-tl" viewBox="0 0 160 160" xmlns="http://www.w3.org/2000/svg">
        <ellipse cx="80" cy="36" rx="22" ry="30" fill="#ff9ec4"/>
        <ellipse cx="122" cy="66" rx="30" ry="22" fill="#ffb8d0"/>
        <ellipse cx="106" cy="116" rx="22" ry="30" fill="#ff9ec4"/>
        <ellipse cx="54" cy="116" rx="22" ry="30" fill="#ffb8d0"/>
        <ellipse cx="38" cy="66" rx="30" ry="22" fill="#ff9ec4"/>
        <circle cx="80" cy="80" r="20" fill="#ffd86b"/>
        <circle cx="80" cy="80" r="11" fill="#f5a623"/>
    </svg>

    <svg class="flower-blossom bottom-left" id="flower-bl" viewBox="0 0 180 180" xmlns="http://www.w3.org/2000/svg">
        <path d="M90 168 Q84 128 92 94" stroke="#5da678" stroke-width="6" fill="none" stroke-linecap="round"/>
        <ellipse cx="64" cy="136" rx="22" ry="11" transform="rotate(-25 64 136)" fill="#7ec496"/>
        <ellipse cx="118" cy="128" rx="22" ry="11" transform="rotate(25 118 128)" fill="#7ec496"/>
        <ellipse cx="90" cy="44" rx="22" ry="28" fill="#f78fb3"/>
        <ellipse cx="128" cy="70" rx="28" ry="22" fill="#f8a5c2"/>
        <ellipse cx="114" cy="112" rx="22" ry="28" fill="#f78fb3"/>
        <ellipse cx="66" cy="112" rx="22" ry="28" fill="#f8a5c2"/>
        <ellipse cx="52" cy="70" rx="28" ry="22" fill="#f78fb3"/>
        <circle cx="90" cy="82" r="18" fill="#ffe07d"/>
    </svg>

    <svg class="flower-blossom top-right" id="flower-tr" viewBox="0 0 160 160" xmlns="http://www.w3.org/2000/svg">
        <ellipse cx="80" cy="38" rx="20" ry="28" fill="#d7b4f8"/>
        <ellipse cx="120" cy="68" rx="28" ry="20" fill="#e5c9ff"/>
        <ellipse cx="105" cy="114" rx="20" ry="28" fill="#d7b4f8"/>
        <ellipse cx="55" cy="114" rx="20" ry="28" fill="#e5c9ff"/>
        <ellipse cx="40" cy="68" rx="28" ry="20" fill="#d7b4f8"/>
        <circle cx="80" cy="80" r="18" fill="#ffe38a"/>
    </svg>
</div>

<div class="christmas-stage" id="christmas-stage" aria-hidden="true">
    <img class="christmas-tree-bg" id="christmas-tree-img" src="/christmas-tree-asset" alt="">
    <div class="christmas-tree-vignette"></div>
    <svg class="christmas-snowman" id="christmas-snowman-img" viewBox="0 0 200 240" xmlns="http://www.w3.org/2000/svg">
        <ellipse cx="100" cy="216" rx="66" ry="14" fill="rgba(255,255,255,0.75)"/>
        <circle cx="100" cy="176" r="46" fill="#ffffff" stroke="#dbeaf7" stroke-width="2"/>
        <circle cx="100" cy="116" r="34" fill="#ffffff" stroke="#dbeaf7" stroke-width="2"/>
        <circle cx="100" cy="66" r="24" fill="#ffffff" stroke="#dbeaf7" stroke-width="2"/>
        <circle cx="92" cy="61" r="3" fill="#23191d"/>
        <circle cx="108" cy="61" r="3" fill="#23191d"/>
        <polygon points="100,66 122,70 100,74" fill="#ff7b29"/>
        <path d="M90 76 Q100 83 110 76" stroke="#23191d" stroke-width="2.5" fill="none" stroke-linecap="round"/>
        <path d="M68 92 Q100 106 132 92 L128 104 Q100 116 72 104 Z" fill="#d93848"/>
        <rect x="114" y="102" width="12" height="28" rx="5" fill="#d93848"/>
        <rect x="74" y="42" width="52" height="7" rx="3.5" fill="#2e8b57"/>
        <path d="M80 42 L85 20 L115 20 L120 42 Z" fill="#d93848"/>
        <circle cx="120" cy="20" r="6" fill="#ffd475"/>
        <circle cx="100" cy="156" r="3.5" fill="#23191d"/>
        <circle cx="100" cy="174" r="3.5" fill="#23191d"/>
        <circle cx="100" cy="192" r="3.5" fill="#23191d"/>
        <path d="M68 118 L34 98 M44 104 L36 90 M42 103 L28 106" stroke="#5c3a21" stroke-width="4" stroke-linecap="round"/>
        <path d="M132 118 L166 98 M156 104 L164 90 M158 103 L172 106" stroke="#5c3a21" stroke-width="4" stroke-linecap="round"/>
    </svg>
</div>


<div class="school-stage" id="school-stage" aria-hidden="true">
    <div class="school-notebook-lines"></div>
    <div class="school-doodle doodle-star">✦</div>
    <div class="school-doodle doodle-abc">A B C</div>
    <div class="school-doodle doodle-pi">π</div>
    <div class="school-paper-plane plane-one">✈</div>
    <div class="school-paper-plane plane-two">✈</div>
    <div class="school-pencil">✏️</div>
    <div class="school-book">📚</div>
    <div class="school-chalk">✧ 2 + 2 = 4 ✧</div>
</div>

<div class="space-stage" id="space-stage" aria-hidden="true">
    <div class="space-stars"></div>
    <div class="space-planet planet-one"></div>
    <div class="space-planet planet-two"></div>
    <div class="space-orbit"></div>
    <div class="space-rocket">🚀</div>
    <div class="space-comet">✦</div>
</div>

<div class="nature-stage" id="nature-stage" aria-hidden="true">
    <!-- ЛЕС: хвойные деревья, холмы и настоящая извилистая тропинка -->
    <div class="scene-art scene-forest">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <defs>
                <linearGradient id="forestPath" x2="0" y2="1"><stop stop-color="#d9b27b"/><stop offset="1" stop-color="#9c7048"/></linearGradient>
                <linearGradient id="forestHill" x2="0" y2="1"><stop stop-color="#83b77a"/><stop offset="1" stop-color="#315f45"/></linearGradient>
            </defs>
            <path d="M0 390 Q250 300 470 390 T900 380 T1600 360 V650 H0Z" fill="#a5c98d" opacity=".55"/>
            <path d="M0 455 Q260 350 520 440 T1030 420 T1600 420 V650 H0Z" fill="url(#forestHill)"/>
            <path d="M690 650 C725 590 835 572 817 520 C796 463 715 444 758 393 C781 366 802 344 805 320 L864 320 C855 365 834 392 829 414 C814 461 917 491 933 550 C948 603 864 627 820 650Z" fill="url(#forestPath)"/>
            <path d="M742 650 C780 592 870 574 850 526 C829 474 752 447 790 400 C812 374 825 349 830 322" fill="none" stroke="#f2d5a5" stroke-width="8" opacity=".55"/>
            <g opacity=".98">
                <path d="M65 560 L140 265 L215 560Z M165 590 L255 215 L345 590Z M1320 600 L1405 235 L1490 600Z M1430 580 L1515 300 L1600 580Z" fill="#315d43"/>
                <path d="M75 465 L140 205 L205 465Z M185 470 L255 160 L325 470Z M1325 475 L1405 180 L1485 475Z M1450 485 L1515 240 L1580 485Z" fill="#427951"/>
                <path d="M132 558V610 M247 575V630 M1400 560V625 M1510 560V620" stroke="#79583a" stroke-width="22"/>
                <circle cx="420" cy="390" r="78" fill="#5b9b61"/><circle cx="510" cy="425" r="66" fill="#76ad68"/>
                <circle cx="1110" cy="400" r="90" fill="#5a965b"/><circle cx="1200" cy="430" r="67" fill="#79ad69"/>
            </g>
            <path d="M0 590 Q260 535 500 595 T1000 585 T1600 570 V650 H0Z" fill="#477d4c" opacity=".8"/>
            <g fill="#f7e7a5"><circle cx="350" cy="560" r="7"/><circle cx="390" cy="575" r="5"/><circle cx="1190" cy="550" r="7"/><circle cx="1250" cy="580" r="5"/></g>
        </svg>
        <span class="scene-float scene-butterfly b1">🦋</span><span class="scene-float scene-butterfly b2">🦋</span><span class="scene-float scene-butterfly b3">🦋</span>
        <span class="scene-glow g1"></span><span class="scene-glow g2"></span><span class="scene-glow g3"></span>
    </div>

    <!-- ОКЕАН: остров, прибой и проплывающие рыбки -->
    <div class="scene-art scene-ocean">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 405 Q180 350 360 405 T720 405 T1080 405 T1440 405 T1800 405 V650 H0Z" fill="#55b6d2" opacity=".62"/>
            <path d="M0 470 Q190 405 380 465 T760 460 T1140 465 T1520 450 T1900 465 V650 H0Z" fill="#238cae" opacity=".8"/>
            <path d="M0 535 Q220 480 440 530 T880 530 T1320 520 T1760 535 V650 H0Z" fill="#126d91" opacity=".9"/>
            <path d="M0 455 Q140 420 280 455 T560 455 T840 455 T1120 455 T1400 455 T1680 455" fill="none" stroke="#e9ffff" stroke-width="10" opacity=".65"/>
            <path d="M520 440 Q800 300 1090 435 Q930 470 700 465Z" fill="#e9d39b"/><path d="M580 430 Q800 345 1035 430" fill="none" stroke="#fff0c8" stroke-width="12"/>
            <path d="M700 425 Q710 305 765 210 Q820 300 820 425Z" fill="#27865e"/><path d="M765 218 Q650 190 625 125 Q730 130 770 204 Q770 125 845 90 Q850 170 775 218 Q875 165 934 190 Q875 255 780 228Z" fill="#2f9b68"/>
            <path d="M875 430 Q870 325 930 255 Q980 340 970 435Z" fill="#338e61"/><path d="M930 260 Q850 220 860 155 Q940 175 940 250 Q990 170 1050 185 Q1035 250 950 275Z" fill="#42a96e"/>
            <g fill="none" stroke="#bff7ff" stroke-width="5" opacity=".8"><path d="M100 520q70-35 140 0t140 0"/><path d="M1110 560q70-35 140 0t140 0"/><path d="M300 590q50-22 100 0t100 0"/></g>
        </svg>
        <span class="scene-float scene-fish f1">🐠</span><span class="scene-float scene-fish f2">🐟</span><span class="scene-float scene-fish f3">🐬</span>
        <span class="scene-cloud c1">☁️</span><span class="scene-cloud c2">☁️</span>
    </div>

    <!-- ОСЕНЬ: деревья в золоте, оранжевые холмы и листопад -->
    <div class="scene-art scene-autumn">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 445 Q300 330 580 445 T1120 430 T1600 420 V650 H0Z" fill="#d99a54" opacity=".7"/>
            <path d="M0 525 Q260 430 520 525 T1040 515 T1560 500 V650 H0Z" fill="#b66d36" opacity=".85"/>
            <g stroke="#765035" stroke-width="31" stroke-linecap="round" fill="none"><path d="M180 650 Q190 460 215 260 M215 340 L100 245 M205 390 L330 275"/><path d="M1380 650 Q1370 455 1390 245 M1385 355 L1270 260 M1390 390 L1510 280"/></g>
            <g><circle cx="210" cy="240" r="128" fill="#d96d32"/><circle cx="115" cy="286" r="78" fill="#e9a23c"/><circle cx="305" cy="295" r="88" fill="#bd522c"/><circle cx="1390" cy="225" r="140" fill="#e8a33c"/><circle cx="1285" cy="285" r="82" fill="#cf6931"/><circle cx="1490" cy="300" r="95" fill="#e9bb55"/></g>
            <path d="M0 600 Q400 530 800 600 T1600 590 V650 H0Z" fill="#8f653b" opacity=".45"/>
            <g fill="#f6ca7a" opacity=".9"><circle cx="500" cy="560" r="7"/><circle cx="540" cy="575" r="5"/><circle cx="1120" cy="570" r="7"/></g>
        </svg>
        <span class="scene-float scene-leaf l1">🍁</span><span class="scene-float scene-leaf l2">🍂</span><span class="scene-float scene-leaf l3">🍁</span><span class="scene-float scene-leaf l4">🍂</span>
    </div>

    <!-- ВЕСНА: цветущий сад, нежные цветы и бабочки -->
    <div class="scene-art scene-spring">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 460 Q280 360 560 455 T1120 455 T1680 450 V650 H0Z" fill="#8fc58c"/>
            <path d="M0 540 Q360 455 720 545 T1440 535 T1800 550 V650 H0Z" fill="#6eae79"/>
            <g stroke="#397e51" stroke-width="8" fill="none"><path d="M170 600q-15-90 12-160 M410 610q5-105-18-170 M1180 620q-10-120 12-190 M1450 620q20-95-5-170 M820 630q-5-110 8-155"/></g>
            <g fill="#ffb5ce"><circle cx="180" cy="418" r="27"/><circle cx="152" cy="438" r="25"/><circle cx="207" cy="442" r="25"/><circle cx="410" cy="440" r="25"/><circle cx="386" cy="460" r="22"/><circle cx="435" cy="462" r="23"/><circle cx="1190" cy="408" r="28"/><circle cx="1160" cy="430" r="24"/><circle cx="1220" cy="435" r="24"/><circle cx="820" cy="470" r="24"/><circle cx="795" cy="488" r="22"/><circle cx="845" cy="490" r="22"/></g>
            <g fill="#ffdf73"><circle cx="180" cy="442" r="13"/><circle cx="410" cy="464" r="12"/><circle cx="1190" cy="438" r="13"/><circle cx="820" cy="492" r="12"/></g>
            <g fill="#fff" opacity=".8"><circle cx="580" cy="540" r="7"/><circle cx="615" cy="565" r="5"/><circle cx="1030" cy="550" r="7"/><circle cx="1080" cy="575" r="5"/></g>
        </svg>
        <span class="scene-float scene-butterfly b1">🦋</span><span class="scene-float scene-butterfly b2">🦋</span><span class="scene-float scene-butterfly b3">🐝</span>
    </div>

    <!-- ТРОПИКИ: песчаный берег, пальмы и яркие птицы -->
    <div class="scene-art scene-tropical">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 440 Q250 390 520 445 T1040 440 T1600 435 V650 H0Z" fill="#f5d38c"/>
            <path d="M0 475 Q260 430 520 480 T1040 475 T1600 468" fill="none" stroke="#fff0bd" stroke-width="18" opacity=".8"/>
            <path d="M0 525 Q260 495 520 525 T1040 520 T1600 525 V650 H0Z" fill="#e9bd73" opacity=".7"/>
            <g stroke="#93623b" stroke-width="30" stroke-linecap="round" fill="none"><path d="M240 570 Q275 365 230 180"/><path d="M1370 575 Q1335 365 1390 160"/></g>
            <g fill="#258c60"><path d="M230 190 Q70 55 30 145 Q120 170 225 210 Q110 205 82 275 Q178 250 240 220 Q190 310 235 325 Q280 250 250 210 Q355 275 405 220 Q330 170 250 190 Q330 100 270 70Z"/><path d="M1390 170 Q1230 35 1195 125 Q1285 155 1385 190 Q1270 190 1240 255 Q1335 230 1395 202 Q1345 290 1390 305 Q1435 230 1405 190 Q1510 260 1565 200 Q1490 150 1410 170 Q1490 80 1430 50Z"/></g>
            <path d="M0 600 Q400 555 800 600 T1600 590 V650 H0Z" fill="#d9aa62" opacity=".8"/>
            <circle cx="1180" cy="145" r="65" fill="#ffe58a" opacity=".9"/>
            <g fill="none" stroke="#fff3c5" stroke-width="6" opacity=".8"><path d="M690 510q70-25 140 0t140 0"/><path d="M910 555q55-20 110 0t110 0"/></g>
        </svg>
        <span class="scene-float scene-bird r1">🦜</span><span class="scene-float scene-bird r2">🕊️</span><span class="scene-float scene-butterfly b2">🦋</span>
    </div>

    <!-- СЕВЕРНОЕ СИЯНИЕ: ночные горы, звёзды и движущиеся ленты сияния -->
    <div class="scene-art scene-aurora">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path class="scene-aurora-ribbon" d="M-50 150 Q280 10 520 145 T1050 125 T1650 80" stroke="#64f2c2"/>
            <path class="scene-aurora-ribbon" d="M-80 230 Q250 70 550 220 T1100 210 T1680 155" stroke="#9b8cff" style="animation-delay:-4s"/>
            <path class="scene-aurora-ribbon" d="M-60 300 Q260 140 580 285 T1120 270 T1660 220" stroke="#65d8e6" style="animation-delay:-7s"/>
            <path d="M0 500 L250 210 L430 420 L700 145 L970 440 L1215 205 L1600 500 V650 H0Z" fill="#304766"/>
            <path d="M180 293 L250 210 L310 315 L270 295 L250 310 L230 285Z M595 260 L700 145 L800 280 L730 250 L700 270 L665 235Z M1135 295 L1215 205 L1300 315 L1240 290 L1215 305 L1185 280Z" fill="#e4f4f3" opacity=".9"/>
            <path d="M0 530 Q350 450 700 540 T1400 520 T1800 535 V650 H0Z" fill="#1f354f"/>
            <g fill="#fff" opacity=".9"><circle cx="170" cy="115" r="4"/><circle cx="420" cy="70" r="3"/><circle cx="1020" cy="95" r="4"/><circle cx="1450" cy="80" r="3"/><circle cx="1300" cy="165" r="3"/></g>
        </svg>
        <span class="scene-float scene-glow g1"></span><span class="scene-float scene-glow g2"></span><span class="scene-float scene-glow g3"></span>
    </div>

    <!-- ПУСТЫНЯ: барханы, кактусы и дрожащий от жары воздух -->
    <div class="scene-art scene-desert">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <circle cx="1230" cy="150" r="78" fill="#ffe6a0" opacity=".95"/>
            <path d="M0 430 Q300 260 650 440 T1300 420 T1800 430 V650 H0Z" fill="#e7b66e"/>
            <path d="M0 510 Q340 390 680 520 T1360 500 T1800 515 V650 H0Z" fill="#d99b58"/>
            <path d="M0 585 Q300 500 600 590 T1200 580 T1800 590 V650 H0Z" fill="#bd8048" opacity=".8"/>
            <g fill="#397d50" stroke="#286441" stroke-width="6"><path d="M280 555 L280 350 Q280 320 305 320 Q330 320 330 350 L330 410 L365 410 L365 350 Q365 325 390 325 Q415 325 415 350 L415 445 L360 465 L360 590Z"/><path d="M1320 560 L1320 360 Q1320 330 1345 330 Q1370 330 1370 360 L1370 420 L1405 420 L1405 365 Q1405 340 1430 340 Q1455 340 1455 365 L1455 475 L1395 490 L1395 590Z"/></g>
            <path d="M80 560 Q390 490 650 575 M900 590 Q1150 520 1510 570" stroke="#f6d69b" stroke-width="7" fill="none" opacity=".7"/>
        </svg>
        <div class="scene-heat"></div><span class="scene-float scene-cloud c1">☁️</span><span class="scene-float scene-glow g2"></span>
    </div>

    <!-- ГОРЫ: снежные вершины, еловые склоны и облака -->
    <div class="scene-art scene-mountain">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 535 L255 220 L450 455 L760 90 L1080 470 L1300 235 L1600 540 V650 H0Z" fill="#789bb3"/>
            <path d="M140 365 L255 220 L360 360 L290 335 L255 355 L220 325Z M610 235 L760 90 L920 275 L820 235 L760 260 L710 215Z M1190 355 L1300 235 L1430 385 L1350 350 L1300 365 L1260 335Z" fill="#f7fbff"/>
            <path d="M0 550 L360 375 L610 545 L900 330 L1180 560 L1450 380 L1700 570 V650 H0Z" fill="#547b92" opacity=".9"/>
            <path d="M0 590 Q350 510 700 600 T1400 585 T1800 595 V650 H0Z" fill="#315b50"/>
            <g fill="#244f48"><path d="M80 610l45-125 45 125z M145 620l55-155 55 155z M1370 620l50-145 50 145z M1450 625l55-160 55 160z M1280 625l40-110 40 110z"/></g>
            <path d="M940 330 Q975 395 1010 475" stroke="#eafaff" stroke-width="16" fill="none" opacity=".8"/>
        </svg>
        <span class="scene-float scene-cloud c1">☁️</span><span class="scene-float scene-cloud c2">☁️</span><span class="scene-float scene-bird r1">🦅</span>
    </div>

    <!-- ПОДВОДНЫЙ МИР: кораллы, водоросли, медузы и стайки рыб -->
    <div class="scene-art scene-underwater">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 560 Q350 500 700 555 T1400 550 T1800 560 V650 H0Z" fill="#1e777e"/>
            <path d="M0 610 Q300 565 600 610 T1200 605 T1800 610 V650 H0Z" fill="#165b67"/>
            <g fill="none" stroke-linecap="round" stroke-width="24"><path d="M130 620 Q100 525 150 455 Q175 420 155 360" stroke="#e87984"/><path d="M150 500l-55-48 M155 465l50-52" stroke="#e87984"/><path d="M330 620 Q380 540 345 465 Q320 420 355 360" stroke="#df9b6b"/><path d="M1370 620 Q1320 520 1360 455 Q1390 410 1365 345" stroke="#e77c9d"/><path d="M1360 485l-55-50 M1360 450l52-58" stroke="#e77c9d"/><path d="M1510 620 Q1485 550 1520 495" stroke="#7acb9f"/></g>
            <g fill="#ec9b81"><circle cx="120" cy="350" r="30"/><circle cx="180" cy="350" r="25"/><circle cx="325" cy="360" r="26"/><circle cx="1380" cy="330" r="29"/><circle cx="1450" cy="350" r="24"/></g>
            <g fill="#4fc3b4" opacity=".8"><path d="M500 610q-20-95 10-180q30 90 10 180z M550 610q45-90 20-160q-35 75-20 160z M1100 610q-20-95 10-180q30 90 10 180z"/></g>
        </svg>
        <span class="scene-float scene-fish f1">🐠</span><span class="scene-float scene-fish f2">🐡</span><span class="scene-float scene-fish f3">🐟</span>
        <span class="scene-bubble q1"></span><span class="scene-bubble q2"></span><span class="scene-bubble q3"></span>
        <span class="scene-float" style="left:47%;top:30%;font-size:52px;animation:glow-pulse 4s ease-in-out infinite">🪼</span>
    </div>

    <!-- ВУЛКАН: кратер, потоки лавы, дым и искры -->
    <div class="scene-art scene-volcano">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 580 Q350 515 700 570 T1400 565 T1800 585 V650 H0Z" fill="#3b2930"/>
            <path d="M300 620 L580 260 L700 300 L810 205 L925 300 L1040 270 L1310 620Z" fill="#49313a"/>
            <path d="M580 260 Q700 300 810 205 Q925 300 1040 270 Q920 330 810 290 Q700 350 580 260Z" fill="#241f2b"/>
            <path d="M715 300 Q810 345 915 300 L940 420 Q875 455 850 545 L795 545 Q775 430 715 300Z" fill="#ff6d36" opacity=".88"/>
            <path d="M760 310 Q810 342 865 310 L880 420 Q835 450 830 535 L810 535 Q800 430 760 310Z" fill="#ffd15d"/>
            <path d="M810 220 Q760 160 800 110 Q835 70 815 25 Q900 85 865 150 Q915 180 890 225Z" fill="#6e5960" opacity=".7"/>
            <path d="M840 220 Q900 170 885 125" stroke="#9b8585" stroke-width="30" stroke-linecap="round" opacity=".45" fill="none"/>
            <path d="M0 620 Q250 580 430 615 M1150 615 Q1370 570 1600 620" stroke="#f05d37" stroke-width="12" fill="none" opacity=".7"/>
        </svg>
        <span class="scene-float scene-ember e1">✦</span><span class="scene-float scene-ember e2">✧</span><span class="scene-float scene-ember e3">✦</span>
    </div>

    <!-- ЛУГ: зелёные холмы, полевые цветы, пчёлы и стрекозы -->
    <div class="scene-art scene-meadow">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 455 Q260 320 520 450 T1040 430 T1600 430 V650 H0Z" fill="#9cc96e"/>
            <path d="M0 535 Q300 420 600 535 T1200 520 T1800 535 V650 H0Z" fill="#75ae59"/>
            <path d="M0 600 Q350 520 700 610 T1400 600 T1800 600 V650 H0Z" fill="#548d4b"/>
            <g stroke="#397b43" stroke-width="7"><path d="M150 620l-8-100 M170 620l25-85 M380 620l-12-90 M1210 620l20-110 M1450 620l-8-95 M980 620l-5-75"/></g>
            <g fill="#ffdf63"><circle cx="145" cy="515" r="15"/><circle cx="205" cy="540" r="12"/><circle cx="380" cy="525" r="16"/><circle cx="1215" cy="505" r="15"/><circle cx="1450" cy="525" r="16"/><circle cx="980" cy="545" r="13"/></g>
            <g fill="#fff4d6"><circle cx="145" cy="515" r="5"/><circle cx="205" cy="540" r="4"/><circle cx="380" cy="525" r="5"/><circle cx="1215" cy="505" r="5"/><circle cx="1450" cy="525" r="5"/><circle cx="980" cy="545" r="4"/></g>
            <g fill="#f7a4c4"><circle cx="560" cy="555" r="10"/><circle cx="585" cy="575" r="8"/><circle cx="1080" cy="560" r="11"/></g>
        </svg>
        <span class="scene-float scene-butterfly b1">🦋</span><span class="scene-float scene-butterfly b2">🦋</span><span class="scene-float scene-butterfly b3">🐝</span>
    </div>

    <!-- САКУРА: цветущие ветви по краям и лепестки, летящие по ветру -->
    <div class="scene-art scene-cherry">
        <svg viewBox="0 0 1600 650" preserveAspectRatio="xMidYMax slice" xmlns="http://www.w3.org/2000/svg">
            <path d="M0 610 Q330 540 650 610 T1300 600 T1800 610 V650 H0Z" fill="#a8c9a0" opacity=".7"/>
            <g fill="none" stroke="#79566a" stroke-width="28" stroke-linecap="round"><path d="M90 650 Q160 420 120 190 Q110 130 55 80 M125 300 Q250 255 315 130 M115 220 Q30 205 5 145"/><path d="M1510 650 Q1440 420 1480 190 Q1490 130 1545 80 M1475 300 Q1350 255 1285 130 M1485 220 Q1570 205 1595 145"/></g>
            <g fill="#f6b8d0"><circle cx="55" cy="85" r="75"/><circle cx="180" cy="155" r="83"/><circle cx="300" cy="120" r="68"/><circle cx="15" cy="205" r="70"/><circle cx="1545" cy="85" r="75"/><circle cx="1420" cy="155" r="83"/><circle cx="1300" cy="120" r="68"/><circle cx="1585" cy="205" r="70"/></g>
            <g fill="#ffdeea"><circle cx="80" cy="95" r="28"/><circle cx="205" cy="170" r="25"/><circle cx="300" cy="125" r="22"/><circle cx="1520" cy="95" r="28"/><circle cx="1395" cy="170" r="25"/><circle cx="1300" cy="125" r="22"/></g>
            <path d="M0 560 Q400 490 800 565 T1600 555" stroke="#d5e7c2" stroke-width="20" fill="none" opacity=".7"/>
        </svg>
        <span class="scene-float scene-petal p1">🌸</span><span class="scene-float scene-petal p2">🌸</span><span class="scene-float scene-petal p3">🌸</span>
    </div>
</div>

<div id="snow-container"></div>

<div class="glass-title drop-item" id="title-trigger" onclick="toggleFallDown()">
    <h1 id="page-heading">🎄 TimLuck 🎄</h1>
</div>

<div class="pages-wrap">
    <section class="page-view active" id="page-calculator" aria-label="Calculator">
        <div class="display drop-item" id="display">
            <button class="power-btn" id="power-btn" type="button" onclick="togglePower()">⏻</button>
            <span class="display-value" id="display-value">0</span>
        </div>

        <div class="buttons">
            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('7'))"><span class="press-fx">7</span></button>
            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('8'))"><span class="press-fx">8</span></button>
            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('9'))"><span class="press-fx">9</span></button>
            <button class="calc-btn op drop-item" type="button" onclick="press(this, () => operation('/'))"><span class="press-fx">÷</span></button>

            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('4'))"><span class="press-fx">4</span></button>
            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('5'))"><span class="press-fx">5</span></button>
            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('6'))"><span class="press-fx">6</span></button>
            <button class="calc-btn op drop-item" type="button" onclick="press(this, () => operation('*'))"><span class="press-fx">×</span></button>

            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('1'))"><span class="press-fx">1</span></button>
            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('2'))"><span class="press-fx">2</span></button>
            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('3'))"><span class="press-fx">3</span></button>
            <button class="calc-btn op drop-item" type="button" onclick="press(this, () => operation('-'))"><span class="press-fx">−</span></button>

            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('0'))"><span class="press-fx">0</span></button>
            <button class="calc-btn drop-item" type="button" onclick="press(this, () => number('.'))"><span class="press-fx">.</span></button>
            <button class="calc-btn op drop-item" type="button" onclick="press(this, () => operation('+'))"><span class="press-fx">+</span></button>
            <button class="calc-btn equal drop-item" type="button" onclick="press(this, calculate)"><span class="press-fx">=</span></button>
        </div>
    </section>

    <section class="page-view" id="page-timer" aria-label="Timer">
        <div class="timer-page-card drop-item">
            <div class="timer-page-top">
                <span class="timer-page-title" id="timer-page-title">⏱ Зимний таймер</span>
                <button class="back-calc-btn" id="timer-back-btn" type="button" onclick="navigateTo('calculator', 'left')">Калькулятор</button>
            </div>

            <div class="timer-circle-display" id="timer-circle">
                <div class="timer-big-readout" id="timer-readout">05:00</div>
                <div class="timer-status-text" id="timer-status">Готов к запуску</div>
            </div>

            <div class="timer-presets">
                <button class="preset-btn" id="preset-1-btn" type="button" onclick="setPresetMinutes(1)">1 мин</button>
                <button class="preset-btn" id="preset-3-btn" type="button" onclick="setPresetMinutes(3)">3 мин</button>
                <button class="preset-btn" id="preset-5-btn" type="button" onclick="setPresetMinutes(5)">5 мин</button>
                <button class="preset-btn" id="preset-10-btn" type="button" onclick="setPresetMinutes(10)">10 мин</button>
            </div>

            <div class="timer-custom-row">
                <label for="timer-minutes" id="timer-min-label">Минуты:</label>
                <input id="timer-minutes" type="number" min="1" max="999" value="5">
            </div>

            <div class="timer-action-row">
                <button class="timer-action-btn primary" id="timer-start-btn" type="button" onclick="startTimer()">Старт</button>
                <button class="timer-action-btn" id="timer-pause-btn" type="button" onclick="pauseTimer()">Пауза</button>
                <button class="timer-action-btn" id="timer-reset-btn" type="button" onclick="resetTimer()">Сброс</button>
            </div>
        </div>
    </section>

    <section class="page-view" id="page-notes" aria-label="Notes">
        <div class="notes-page-card drop-item">
            <div class="timer-page-top">
                <span class="timer-page-title" id="notes-page-title">🔒 Заметки</span>
                <button class="back-calc-btn" id="notes-back-btn" type="button" onclick="navigateTo('calculator', 'right')">Калькулятор</button>
            </div>

            <div class="pin-pad-card" id="note-pin-box" style="display: none;">
                <div class="pin-heading" id="pin-heading">Создайте PIN-код</div>
                <p class="pin-sub" id="pin-sub">Придумайте 4-значный PIN-код для доступа к заметкам.</p>

                <div class="pin-dots" id="pin-dots">
                    <span class="pin-dot"></span>
                    <span class="pin-dot"></span>
                    <span class="pin-dot"></span>
                    <span class="pin-dot"></span>
                </div>

                <div class="note-error-text" id="pin-error"></div>

                <div class="pin-keypad">
                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('1')">1</button>
                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('2')">2</button>
                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('3')">3</button>

                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('4')">4</button>
                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('5')">5</button>
                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('6')">6</button>

                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('7')">7</button>
                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('8')">8</button>
                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('9')">9</button>

                    <button class="pin-key-btn action" id="pin-clear-btn" type="button" onclick="clearPinInput()">C</button>
                    <button class="pin-key-btn" type="button" onclick="pressPinDigit('0')">0</button>
                    <button class="pin-key-btn action" id="pin-back-btn" type="button" onclick="backspacePinDigit()">⌫</button>
                </div>

                <button class="note-danger-btn" id="pin-reset-vault-btn" type="button" style="width: 100%; display: none;" onclick="resetNotesVault()">
                    Сбросить PIN и заметки
                </button>
            </div>

            <div class="notes-vault" id="notes-vault" style="display: none;">
                <div class="notes-top-actions">
                    <button class="note-secondary-btn" id="notes-lock-btn" type="button" onclick="lockNotes()">🔒 Закрыть</button>
                    <button class="note-danger-btn" id="notes-reset-pin-btn" type="button" onclick="resetNotesVault()">Сброс PIN</button>
                </div>

                <div class="note-composer">
                    <input class="note-title-input" id="note-title-input" type="text" maxlength="80" placeholder="Заголовок заметки...">
                    <textarea class="note-body-textarea" id="note-body-textarea" maxlength="2000" placeholder="Напишите заметку..."></textarea>
                    <div class="note-error-text" id="note-form-error"></div>
                    <button class="note-primary-btn" id="note-add-btn" type="button" onclick="addNote()">Добавить заметку</button>
                </div>

                <div class="notes-list" id="notes-list"></div>
            </div>
        </div>
    </section>

    <section class="page-view" id="page-themes" aria-label="Themes">
        <div class="themes-page-card drop-item">
            <div class="timer-page-top">
                <span class="timer-page-title" id="themes-page-title">🎨 Темы и снег</span>
                <button class="back-calc-btn" id="themes-back-btn" type="button" onclick="navigateTo('calculator', 'down')">Назад</button>
            </div>

            <div class="theme-section-label" id="themes-colors-label">Обычные цвета</div>
            <div class="theme-grid">
                <button class="theme-option-btn" data-theme="dark" type="button" onclick="selectTheme('dark')">
                    <span class="theme-swatch dark"></span>
                    <span data-t="theme_dark">Тёмная</span>
                </button>
                <button class="theme-option-btn" data-theme="light" type="button" onclick="selectTheme('light')">
                    <span class="theme-swatch light"></span>
                    <span data-t="theme_light">Светлая</span>
                </button>
                <button class="theme-option-btn" data-theme="purple" type="button" onclick="selectTheme('purple')">
                    <span class="theme-swatch purple"></span>
                    <span data-t="theme_purple">Фиолетовая</span>
                </button>
                <button class="theme-option-btn" data-theme="blue" type="button" onclick="selectTheme('blue')">
                    <span class="theme-swatch blue"></span>
                    <span data-t="theme_blue">Синяя</span>
                </button>
                <button class="theme-option-btn" data-theme="emerald" type="button" onclick="selectTheme('emerald')">
                    <span class="theme-swatch emerald"></span>
                    <span data-t="theme_emerald">Изумрудная</span>
                </button>
                <button class="theme-option-btn" data-theme="sunset" type="button" onclick="selectTheme('sunset')">
                    <span class="theme-swatch sunset"></span>
                    <span data-t="theme_sunset">Закатная</span>
                </button>
                <button class="theme-option-btn" data-theme="lavender" type="button" onclick="selectTheme('lavender')">
                    <span class="theme-swatch lavender"></span>
                    <span data-t="theme_lavender">Лавандовая</span>
                </button>
                <button class="theme-option-btn" data-theme="amber" type="button" onclick="selectTheme('amber')">
                    <span class="theme-swatch amber"></span>
                    <span data-t="theme_amber">Янтарная</span>
                </button>
            </div>

            <div class="theme-section-label" id="themes-decorated-label">Украшенные темы</div>
            <div class="theme-grid">
                <button class="theme-option-btn" data-theme="flowers" type="button" onclick="selectTheme('flowers')">
                    <span class="theme-swatch flowers"></span>
                    <span data-t="theme_flowers">🌸 Цветы</span>
                </button>
                <button class="theme-option-btn active" data-theme="christmas" type="button" onclick="selectTheme('christmas')">
                    <span class="theme-swatch christmas"></span>
                    <span data-t="theme_christmas">🎄 Рождество</span>
                </button>
                <button class="theme-option-btn" data-theme="neon" type="button" onclick="selectTheme('neon')">
                    <span class="theme-swatch neon"></span>
                    <span data-t="theme_neon">🌌 Неон</span>
                </button>
                <button class="theme-option-btn" data-theme="frost" type="button" onclick="selectTheme('frost')">
                    <span class="theme-swatch frost"></span>
                    <span data-t="theme_frost">❄️ Мороз</span>
                </button>
                <button class="theme-option-btn" data-theme="school" type="button" onclick="selectTheme('school')">
                    <span class="theme-swatch school"></span>
                    <span data-t="theme_school">📚 Школьная</span>
                </button>
                <button class="theme-option-btn" data-theme="space" type="button" onclick="selectTheme('space')">
                    <span class="theme-swatch space"></span>
                    <span data-t="theme_space">🚀 Космос</span>
                </button>
                <button class="theme-option-btn" data-theme="forest" type="button" onclick="selectTheme('forest')">
                    <span class="theme-swatch forest"></span>
                    <span data-t="theme_forest">🌲 Лес</span>
                </button>
                <button class="theme-option-btn" data-theme="ocean" type="button" onclick="selectTheme('ocean')">
                    <span class="theme-swatch ocean"></span>
                    <span data-t="theme_ocean">🌊 Океан</span>
                </button>
                <button class="theme-option-btn" data-theme="autumn" type="button" onclick="selectTheme('autumn')">
                    <span class="theme-swatch autumn"></span>
                    <span data-t="theme_autumn">🍂 Осень</span>
                </button>
                <button class="theme-option-btn" data-theme="spring" type="button" onclick="selectTheme('spring')">
                    <span class="theme-swatch spring"></span>
                    <span data-t="theme_spring">🌷 Весна</span>
                </button>
                <button class="theme-option-btn" data-theme="tropical" type="button" onclick="selectTheme('tropical')">
                    <span class="theme-swatch tropical"></span>
                    <span data-t="theme_tropical">🌴 Тропики</span>
                </button>
                <button class="theme-option-btn" data-theme="aurora" type="button" onclick="selectTheme('aurora')">
                    <span class="theme-swatch aurora"></span>
                    <span data-t="theme_aurora">🌌 Северное сияние</span>
                </button>
                <button class="theme-option-btn" data-theme="desert" type="button" onclick="selectTheme('desert')">
                    <span class="theme-swatch desert"></span>
                    <span data-t="theme_desert">🏜️ Пустыня</span>
                </button>
                <button class="theme-option-btn" data-theme="mountain" type="button" onclick="selectTheme('mountain')">
                    <span class="theme-swatch mountain"></span>
                    <span data-t="theme_mountain">🏔️ Горы</span>
                </button>
                <button class="theme-option-btn" data-theme="underwater" type="button" onclick="selectTheme('underwater')">
                    <span class="theme-swatch underwater"></span>
                    <span data-t="theme_underwater">🪸 Подводный мир</span>
                </button>
                <button class="theme-option-btn" data-theme="volcano" type="button" onclick="selectTheme('volcano')">
                    <span class="theme-swatch volcano"></span>
                    <span data-t="theme_volcano">🌋 Вулкан</span>
                </button>
                <button class="theme-option-btn" data-theme="meadow" type="button" onclick="selectTheme('meadow')">
                    <span class="theme-swatch meadow"></span>
                    <span data-t="theme_meadow">🌻 Луг</span>
                </button>
                <button class="theme-option-btn" data-theme="cherry" type="button" onclick="selectTheme('cherry')">
                    <span class="theme-swatch cherry"></span>
                    <span data-t="theme_cherry">🌸 Сакура</span>
                </button>
            </div>

            <div class="theme-section-row" style="margin-top: 4px;">
                <span class="theme-section-label" id="themes-fav-label">⭐ Избранное</span>
            </div>

            <div class="favorite-tank-card">
                <div class="favorite-tank-header">
                    <span class="favorite-tank-title" id="tanks-theme-title">❄ Снежные танки</span>
                    <span class="favorite-slots-pill" id="tank-dev-badge">В разработке</span>
                </div>
                <p class="favorite-tank-desc" id="tank-dev-desc">
                    В разработке.
                </p>
                <div class="favorite-tank-actions">
                    <button class="claim-tank-btn" id="claim-tanks-btn" type="button" onclick="activateTanksIfOwner()">
                        Открыть тему
                    </button>
                    <button class="replay-tanks-btn" id="replay-tanks-btn" type="button" onclick="triggerTanksRollout()">
                        Повтор
                    </button>
                </div>
            </div>

            <div class="theme-section-label" id="themes-snow-label">Снег</div>
            <div class="snow-toggle-row">
                <button class="theme-option-btn active" id="snow-on-btn" type="button" onclick="setSnowEnabled(true)">
                    <span data-t="snow_on">❄ Со снегом</span>
                </button>
                <button class="theme-option-btn" id="snow-off-btn" type="button" onclick="setSnowEnabled(false)">
                    <span data-t="snow_off">Без снега</span>
                </button>
            </div>
        </div>
    </section>

    <section class="page-view" id="page-profile" aria-label="Profile">
        <div class="profile-page-card drop-item">
            <div class="timer-page-top">
                <span class="timer-page-title" id="profile-page-title">🪪 Ваш профиль</span>
                <button class="back-calc-btn" id="profile-back-btn" type="button" onclick="navigateTo('calculator', 'down')">Назад</button>
            </div>

            <input id="avatar-file-input" type="file" accept="image/*" style="display: none;" onchange="handleAvatarUpload(event)">
            <input id="banner-file-input" type="file" accept="image/*" style="display: none;" onchange="handleBannerUpload(event)">

            <div class="profile-showcase">
                <div class="profile-banner-wrap">
                    <img class="profile-banner-img" id="profile-banner-img" alt="">
                    <span class="profile-banner-placeholder" id="profile-banner-placeholder">Баннер профиля</span>
                </div>

                <div class="profile-identity-bar">
                    <div class="profile-avatar-tag-row">
                        <div class="avatar-circle" id="profile-avatar-box">?</div>
                        <span class="role-oval-badge newcomer-badge" id="profile-role-badge">Новичок</span>
                    </div>

                    <div class="profile-meta">
                        <div class="profile-name" id="profile-display-name">Гость</div>
                        <div class="profile-username-line" id="profile-username-line">@guest</div>
                        <div class="profile-sub" id="profile-status-text">Вы не вошли в аккаунт</div>
                        <div class="profile-ban-status" id="profile-ban-status" role="status"></div>
                        <div class="profile-stats-row">
                            <button class="profile-stat-pill" id="profile-friends-pill" type="button" onclick="openFriendsPage()">
                                👥 Друзья: 0
                            </button>
                        </div>
                    </div>

                    <div class="profile-actions" id="profile-logged-in-actions" style="display: none;">
                        <button class="note-secondary-btn" id="upload-avatar-btn" type="button" onclick="triggerAvatarPicker()">
                            🖼 Аватарка
                        </button>
                        <button class="note-secondary-btn" id="remove-avatar-btn" type="button" onclick="removeAvatar()">
                            Убрать аву
                        </button>
                        <button class="note-secondary-btn" id="upload-banner-btn" type="button" onclick="triggerBannerPicker()">
                            🏳 Баннер
                        </button>
                        <button class="note-secondary-btn" id="remove-banner-btn" type="button" onclick="removeBanner()">
                            Убрать баннер
                        </button>
                    </div>

                    <div class="profile-actions" id="profile-guest-actions">
                        <button class="note-primary-btn" id="profile-open-auth-btn" type="button" onclick="openAuthModal('login')">
                            Войти или зарегистрироваться
                        </button>
                    </div>
                </div>
            </div>

            <div class="profile-edit-card" id="profile-tg-editor" style="display: none;">
                <div class="tg-field-row">
                    <label class="tg-field-label" for="profile-nick-input" id="profile-nick-label">Никнейм</label>
                    <input class="note-title-input" id="profile-nick-input" type="text" maxlength="32" placeholder="Ваш ник...">
                </div>

                <div class="tg-field-row">
                    <label class="tg-field-label" for="profile-username-input" id="profile-username-label">Имя пользователя (юз как в Telegram)</label>
                    <div class="tg-username-box">
                        <span class="tg-at-prefix">@</span>
                        <input class="tg-username-input" id="profile-username-input" type="text" maxlength="24" placeholder="username">
                    </div>
                </div>

                <div class="note-error-text" id="profile-tg-feedback"></div>
                <button class="note-primary-btn" id="save-profile-tg-btn" type="button" onclick="saveProfileNickAndUsername()">
                    Сохранить ник и юз
                </button>
            </div>
        </div>
    </section>

    <section class="page-view" id="page-friends" aria-label="Friends">
        <div class="friends-page-card drop-item">
            <div class="timer-page-top">
                <span class="timer-page-title" id="friends-page-title">👥 Друзья</span>
                <button class="back-calc-btn" id="friends-back-btn" type="button" onclick="navigateTo('calculator', 'down')">Назад</button>
            </div>

            <div class="profile-edit-card">
                <label class="tg-field-label" for="friend-username-input" id="friend-add-label">Добавить друга по @юзу</label>
                <div class="friends-add-row">
                    <div class="tg-username-box" style="flex: 1;">
                        <span class="tg-at-prefix">@</span>
                        <input class="tg-username-input" id="friend-username-input" type="text" maxlength="24" placeholder="username">
                    </div>
                    <button class="note-primary-btn" id="friend-add-btn" type="button" onclick="addFriendByUsername()">
                        Добавить
                    </button>
                </div>
                <div class="note-error-text" id="friend-feedback"></div>
            </div>

            <div class="friends-list" id="friends-list"></div>
        </div>
    </section>

    <section class="page-view" id="page-settings" aria-label="Settings">
        <div class="settings-page-card drop-item">
            <div class="timer-page-top">
                <span class="timer-page-title" id="settings-page-title">⚙ Настройки</span>
                <button class="back-calc-btn" id="settings-back-btn" type="button" onclick="navigateTo('calculator', 'down')">Назад</button>
            </div>

            <div class="theme-section-label" id="settings-lang-label">Язык / Language</div>
            <div class="lang-grid">
                <button class="theme-option-btn active" id="lang-ru-btn" type="button" onclick="setLanguage('ru')">
                    <span>🇷🇺 Русский</span>
                </button>
                <button class="theme-option-btn" id="lang-en-btn" type="button" onclick="setLanguage('en')">
                    <span>🇬🇧 English</span>
                </button>
            </div>

            <div class="theme-section-label" id="settings-account-label">Сеанс</div>
            <div class="settings-box">
                <div class="profile-sub" id="settings-session-status">Вы не вошли в аккаунт</div>
                <div class="profile-actions" id="settings-logged-in-actions" style="display: none;">
                    <button class="note-danger-btn" id="logout-btn" type="button" onclick="logoutAccount()">
                        Выйти из аккаунта
                    </button>
                </div>
                <div class="profile-actions" id="settings-guest-actions">
                    <button class="note-primary-btn" id="open-auth-btn" type="button" onclick="openAuthModal('login')">
                        Войти или зарегистрироваться
                    </button>
                </div>
            </div>
        </div>
    </section>
</div>

<div class="bottom-dock drop-item">
    <button class="dock-arrow prev" id="dock-prev-btn" type="button" onclick="handleArrow('left')">‹</button>

    <button class="dock-pill" id="themes-dock-btn" type="button" onclick="openThemesPage()">
        <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 3a9 9 0 0 0 0 18c1.1 0 2-.9 2-2 0-.5-.2-1-.5-1.3-.3-.3-.5-.8-.5-1.3 0-1.1.9-2 2-2h2.3c2.1 0 3.7-1.7 3.7-3.7C22 6.2 17.5 3 12 3zm-4.5 9a1.5 1.5 0 1 1 0-3 1.5 1.5 0 0 1 0 3zm3-4a1.5 1.5 0 1 1 0-3 1.5 1.5 0 0 1 0 3zm5 0a1.5 1.5 0 1 1 0-3 1.5 1.5 0 0 1 0 3zm3 4a1.5 1.5 0 1 1 0-3 1.5 1.5 0 0 1 0 3z"/>
        </svg>
        <span id="dock-themes-label">Темы</span>
    </button>

    <button class="dock-pill" id="profile-dock-btn" type="button" onclick="openProfilePage()">
        <span id="dock-profile-label">Профиль</span>
    </button>

    <button class="dock-pill" id="friends-dock-btn" type="button" onclick="openFriendsPage()">
        <span id="dock-friends-label">Друзья</span>
    </button>

    <button class="dock-pill" id="settings-dock-btn" type="button" onclick="openSettingsPage()">
        <span id="dock-settings-label">⚙ Настройки</span>
    </button>

    <button class="dock-arrow next" id="dock-next-btn" type="button" onclick="handleArrow('right')">›</button>
</div>

<div class="ground">
    <div class="snow-pile" id="snow-pile"></div>
</div>

<script>
const OWNER_EMAIL = "wissarion0@gmail.com";
const FIRST_USERNAME = "666";

const THEME_STORAGE_KEY = "timluck_selected_theme_v1";
const SNOW_STORAGE_KEY = "timluck_snow_enabled_v1";
const LANG_STORAGE_KEY = "timluck_lang_v1";
const ACCOUNTS_STORAGE_KEY = "timluck_accounts_v1";
const CURRENT_USER_KEY = "timluck_current_user_v1";
const AUTH_SEEN_KEY = "timluck_auth_prompt_seen_v1";
const GUEST_SIXTY_SEVEN_KEY = "timluck_67_penalty_guest_v1";
const SIXTY_SEVEN_BAN_MS = 24 * 60 * 60 * 1000;

const ALLOWED_THEMES = [
    "dark", "light", "purple", "blue", "emerald", "sunset", "lavender", "amber",
    "flowers", "christmas", "neon", "frost", "tanks", "school", "space", "forest", "ocean", "autumn", "spring", "tropical", "aurora", "desert", "mountain", "underwater", "volcano", "meadow", "cherry"
];

const I18N = {
    ru: {
        title_calc: "TimLuck",
        title_timer: "TimLuck • Таймер",
        title_notes: "TimLuck • Заметки",
        title_themes: "TimLuck • Темы",
        title_profile: "TimLuck • Профиль",
        title_friends: "TimLuck • Друзья",
        title_settings: "TimLuck • Настройки",
        dock_themes: "Темы",
        dock_profile: "Профиль",
        dock_friends: "Друзья",
        dock_settings: "Настройки",
        corner_friends: "Друзья",
        back: "Назад",
        to_calc: "Калькулятор",
        timer_title: "⏱ Зимний таймер",
        timer_ready: "Готов к запуску",
        timer_running: "Идёт отсчёт...",
        timer_paused: "На паузе",
        timer_reset: "Сброшено",
        timer_done_snow: "Время вышло! ❄",
        timer_done: "Время вышло!",
        preset_min: "мин",
        minutes_label: "Минуты:",
        start: "Старт",
        pause: "Пауза",
        reset: "Сброс",
        notes_title: "🔒 Заметки",
        lock_notes: "🔒 Закрыть",
        reset_pin: "Сброс PIN",
        reset_pin_full: "Сбросить PIN и заметки",
        note_title_ph: "Заголовок заметки...",
        note_body_ph: "Напишите заметку...",
        add_note: "Добавить заметку",
        no_notes: "Заметок пока нет. Создайте первую выше.",
        delete_note: "Удалить",
        themes_title: "🎨 Темы и снег",
        colors_label: "Обычные цвета",
        decorated_label: "Украшенные темы",
        fav_label: "⭐ Избранное",
        tanks_title: "❄ Снежные танки",
        dev_badge: "В разработке",
        dev_desc_locked: "В разработке.",
        dev_desc_unlocked: "В разработке. Доступ открыт для аккаунта владельца.",
        open_theme: "Открыть тему",
        replay_btn: "Повтор",
        snow_label: "Снег",
        theme_dark: "Тёмная",
        theme_light: "Светлая",
        theme_purple: "Фиолетовая",
        theme_blue: "Синяя",
        theme_emerald: "Изумрудная",
        theme_sunset: "Закатная",
        theme_lavender: "Лавандовая",
        theme_amber: "Янтарная",
        theme_flowers: "🌸 Цветы",
        theme_christmas: "🎄 Рождество",
        theme_neon: "🌌 Неон",
        theme_frost: "❄️ Мороз",
        theme_school: "📚 Школьная",
        theme_space: "🚀 Космос",
        theme_forest: "🌲 Лес",
        theme_ocean: "🌊 Океан",
        theme_autumn: "🍂 Осень",
        theme_spring: "🌷 Весна",
        theme_tropical: "🌴 Тропики",
        theme_aurora: "🌌 Северное сияние",
        theme_desert: "🏜️ Пустыня",
        theme_mountain: "🏔️ Горы",
        theme_underwater: "🪸 Подводный мир",
        theme_volcano: "🌋 Вулкан",
        theme_meadow: "🌻 Луг",
        theme_cherry: "🌸 Сакура",
        snow_on: "❄ Со снегом",
        snow_off: "Без снега",
        profile_title: "🪪 Ваш профиль",
        banner_placeholder: "Баннер профиля",
        tag_owner: "Владелец",
        tag_first: "✦ Первый",
        tag_helper: "✦ Помощник",
        tag_newcomer: "Новичок",
        tag_guest: "Гость",
        nick_label: "Никнейм",
        nick_ph: "Ваш ник...",
        username_label: "Имя пользователя (@юз как в Telegram)",
        username_ph: "username",
        save_tg_btn: "Сохранить ник и юз",
        friends_count_prefix: "👥 Друзья:",
        friends_title: "👥 Друзья",
        friend_add_label: "Добавить друга по @юзу",
        friend_add_btn: "Добавить",
        open_friend_profile: "Профиль",
        friend_modal_title: "Профиль друга",
        remove_friend: "Удалить",
        no_friends: "Список друзей пока пуст. Добавьте кого-нибудь по @юзу.",
        err_need_login_friends: "Войдите в аккаунт, чтобы менять профиль и добавлять друзей.",
        err_invalid_username: "Юз: 3–24 символа, только латиница, цифры и _.",
        err_username_taken: "Этот @юз уже занят. Выберите другой.",
        ok_profile_saved: "Ник и @юз сохранены!",
        err_friend_not_found: "Пользователь с таким @юзом не найден.",
        err_friend_self: "Нельзя добавить самого себя в друзья.",
        err_friend_exists: "Этот пользователь уже в друзьях.",
        ok_friend_added: "Добавлен в друзья!",
        settings_title: "⚙ Настройки",
        lang_label: "Язык",
        account_label: "Сеанс",
        guest_name: "Гость",
        guest_status: "Вы не вошли в аккаунт",
        signed_in_status: "Авторизован по почте",
        profile_permanent_ban: "🚫 Аккаунт заблокирован навсегда. Статус блокировки сохранён на сервере.",
        profile_temporary_ban: "⛔ Калькулятор временно заблокирован до: ",
        upload_avatar: "🖼 Аватарка",
        remove_avatar: "Убрать аву",
        upload_banner: "🏳 Баннер",
        remove_banner: "Убрать баннер",
        logout: "Выйти из аккаунта",
        auth_open_btn: "Войти или зарегистрироваться",
        auth_badge: "👤 Аккаунт",
        auth_heading: "Вход или регистрация",
        auth_sub: "Введите почту, чтобы войти или создать новый аккаунт.",
        auth_tab_login: "Войти",
        auth_tab_reg: "Регистрация",
        auth_email_lbl: "Электронная почта",
        auth_next: "Продолжить",
        auth_change_email: "Изменить",
        auth_pwd_login_lbl: "Введите пароль",
        auth_pwd_reg_lbl: "Создайте пароль",
        auth_pwd_confirm_lbl: "Повторите пароль",
        auth_pwd_ph: "Введите пароль",
        auth_pwd_create_ph: "Придумайте пароль (от 4 символов)",
        auth_pwd_confirm_ph: "Повторите пароль",
        auth_login_submit: "Войти",
        auth_reg_submit: "Создать аккаунт",
        auth_skip: "Продолжить без входа",
        err_email_empty: "Введите электронную почту.",
        err_email_invalid: "Укажите корректный адрес почты.",
        err_account_not_found: "Аккаунт с такой почтой не найден. Переключитесь на «Регистрация».",
        err_account_exists: "Такая почта уже зарегистрирована. Переключитесь на «Войти».",
        err_pwd_short: "Пароль должен быть не короче 4 символов.",
        err_pwd_mismatch: "Пароли не совпадают.",
        err_pwd_wrong: "Неверный пароль.",
        disc_badge: "🎄 Бета-тест 🎄",
        disc_title: "Дисклеймер",
        disc_p1: "Этот сайт — бета-тест будущего приложения <strong>TimLuck</strong>. Возможны недочёты и сбои.",
        disc_p2: "Если найдёте много багов, напишите на почту:",
        disc_ok: "Понятно"
    },
    en: {
        title_calc: "TimLuck",
        title_timer: "TimLuck • Timer",
        title_notes: "TimLuck • Notes",
        title_themes: "TimLuck • Themes",
        title_profile: "TimLuck • Profile",
        title_friends: "TimLuck • Friends",
        title_settings: "TimLuck • Settings",
        dock_themes: "Themes",
        dock_profile: "Profile",
        dock_friends: "Friends",
        dock_settings: "Settings",
        corner_friends: "Friends",
        back: "Back",
        to_calc: "Calculator",
        timer_title: "⏱ Winter Timer",
        timer_ready: "Ready to start",
        timer_running: "Counting down...",
        timer_paused: "Paused",
        timer_reset: "Reset",
        timer_done_snow: "Time is up! ❄",
        timer_done: "Time is up!",
        preset_min: "min",
        minutes_label: "Minutes:",
        start: "Start",
        pause: "Pause",
        reset: "Reset",
        notes_title: "🔒 Notes",
        lock_notes: "🔒 Lock",
        reset_pin: "Reset PIN",
        reset_pin_full: "Reset PIN & notes",
        note_title_ph: "Note title...",
        note_body_ph: "Write a note...",
        add_note: "Add Note",
        no_notes: "No notes yet. Create your first one above.",
        delete_note: "Delete",
        themes_title: "🎨 Themes & Snow",
        colors_label: "Plain Colors",
        decorated_label: "Decorated Themes",
        fav_label: "⭐ Favorites",
        tanks_title: "❄ Snow Tanks",
        dev_badge: "In development",
        dev_desc_locked: "In development.",
        dev_desc_unlocked: "In development. Unlocked for owner account.",
        open_theme: "Open Theme",
        replay_btn: "Replay",
        snow_label: "Snow",
        theme_dark: "Dark",
        theme_light: "Light",
        theme_purple: "Purple",
        theme_blue: "Blue",
        theme_emerald: "Emerald",
        theme_sunset: "Sunset",
        theme_lavender: "Lavender",
        theme_amber: "Amber",
        theme_flowers: "🌸 Flowers",
        theme_christmas: "🎄 Christmas",
        theme_neon: "🌌 Neon",
        theme_frost: "❄️ Frost",
        theme_school: "📚 School",
        theme_space: "🚀 Space",
        theme_forest: "🌲 Forest",
        theme_ocean: "🌊 Ocean",
        theme_autumn: "🍂 Autumn",
        theme_spring: "🌷 Spring",
        theme_tropical: "🌴 Tropical",
        theme_aurora: "🌌 Aurora",
        theme_desert: "🏜️ Desert",
        theme_mountain: "🏔️ Mountains",
        theme_underwater: "🪸 Underwater",
        theme_volcano: "🌋 Volcano",
        theme_meadow: "🌻 Meadow",
        theme_cherry: "🌸 Cherry Blossom",
        snow_on: "❄ With Snow",
        snow_off: "No Snow",
        profile_title: "🪪 Your Profile",
        banner_placeholder: "Profile Banner",
        tag_owner: "Owner",
        tag_first: "✦ First",
        tag_helper: "✦ Helper",
        tag_newcomer: "Newcomer",
        tag_guest: "Guest",
        nick_label: "Nickname",
        nick_ph: "Your nickname...",
        username_label: "Username (@handle like Telegram)",
        username_ph: "username",
        save_tg_btn: "Save Nick & Username",
        friends_count_prefix: "👥 Friends:",
        friends_title: "👥 Friends",
        friend_add_label: "Add friend by @username",
        friend_add_btn: "Add",
        open_friend_profile: "Profile",
        friend_modal_title: "Friend Profile",
        remove_friend: "Remove",
        no_friends: "No friends yet. Add someone by @username.",
        err_need_login_friends: "Sign in to edit your profile and add friends.",
        err_invalid_username: "Username: 3–24 chars, letters, numbers, and _ only.",
        err_username_taken: "This @username is already taken. Pick another one.",
        ok_profile_saved: "Nick and @username saved!",
        err_friend_not_found: "No user found with this @username.",
        err_friend_self: "You cannot add yourself as a friend.",
        err_friend_exists: "This user is already in your friends list.",
        ok_friend_added: "Added to friends!",
        friend_request_sent: "Friend request sent!",
        friend_request_received: "wants to be your friend",
        friend_request_accepted: "friend request accepted",
        friend_request_rejected: "friend request declined",
        notifications_title: "Notifications",
        notifications_empty: "No notifications",
        approve: "Accept",
        reject: "Decline",
        settings_title: "⚙ Settings",
        lang_label: "Language",
        account_label: "Session",
        guest_name: "Guest",
        guest_status: "You are not signed in",
        signed_in_status: "Signed in with email",
        profile_permanent_ban: "🚫 This account is permanently blocked. The ban status is saved on the server.",
        profile_temporary_ban: "⛔ Calculator temporarily blocked until: ",
        upload_avatar: "🖼 Avatar",
        remove_avatar: "Remove Avatar",
        upload_banner: "🏳 Banner",
        remove_banner: "Remove Banner",
        logout: "Sign Out",
        auth_open_btn: "Sign In or Register",
        auth_badge: "👤 Account",
        auth_heading: "Sign In or Register",
        auth_sub: "Enter your email to sign in or create an account.",
        auth_tab_login: "Sign In",
        auth_tab_reg: "Register",
        auth_email_lbl: "Email address",
        auth_next: "Continue",
        auth_change_email: "Change",
        auth_pwd_login_lbl: "Enter password",
        auth_pwd_reg_lbl: "Create password",
        auth_pwd_confirm_lbl: "Confirm password",
        auth_pwd_ph: "Enter password",
        auth_pwd_create_ph: "Create password (4+ chars)",
        auth_pwd_confirm_ph: "Repeat password",
        auth_login_submit: "Sign In",
        auth_reg_submit: "Create Account",
        auth_skip: "Continue as guest",
        err_email_empty: "Please enter your email.",
        err_email_invalid: "Please enter a valid email address.",
        err_account_not_found: "No account with this email. Switch to Register.",
        err_account_exists: "This email is already registered. Switch to Sign In.",
        err_pwd_short: "Password must be at least 4 characters.",
        err_pwd_mismatch: "Passwords do not match.",
        err_pwd_wrong: "Incorrect password.",
        disc_badge: "🎄 Beta Test 🎄",
        disc_title: "Disclaimer",
        disc_p1: "This site is a beta test of the upcoming <strong>TimLuck</strong> app. Bugs may occur.",
        disc_p2: "If you find many bugs, email:",
        disc_ok: "Got it"
    }
};

let memoryLang = "ru";
let memoryAccounts = {};
let memoryCurrentUser = "";
let memoryAuthSeen = false;
let inspectedFriendEmail = "";

function readSavedLang() {
    try {
        const l = (localStorage.getItem(LANG_STORAGE_KEY) || "").trim();
        if (l === "en" || l === "ru") {
            memoryLang = l;
            return l;
        }
    } catch {}
    return memoryLang;
}

let currentLang = readSavedLang();

function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.ru[key] || key;
}

function setTextSafe(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
}

function setHtmlSafe(id, value) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = value;
}

function setPlaceholderSafe(id, value) {
    const el = document.getElementById(id);
    if (el) el.placeholder = value;
}

function sanitizeUsername(raw) {
    return (raw || "").trim().replace(/^@+/, "").toLowerCase().replace(/[^a-z0-9_]/g, "").slice(0, 24);
}

function isValidUsername(u) {
    return /^[a-z0-9_]{3,24}$/.test(u);
}

function isFirstUsername(username) {
    return sanitizeUsername(username) === FIRST_USERNAME;
}

function isOwnerUsername(username) {
    return sanitizeUsername(username) === "666";
}

function isHelperUsername(username) {
    return sanitizeUsername(username) === "777";
}

function applyRoleBadgeStyle(badgeEl, avatarEl, email, username) {
    if (!badgeEl) return;

    const owner = isOwnerEmail(email);
    const isUsernameOwner = isOwnerUsername(username);
    const isFirst = isFirstUsername(username);
    const isHelper = isHelperUsername(username);

    badgeEl.classList.remove("owner-shimmer", "first-luminous-aura", "helper-shimmer", "newcomer-badge");
    if (avatarEl) avatarEl.classList.remove("first-aura");

    // @666 должен выглядеть ТОЧНО так же, как @777; меняется только надпись.
    if (isUsernameOwner) {
        badgeEl.textContent = t("tag_owner");
        badgeEl.classList.add("helper-shimmer");
    } else if (isHelper) {
        badgeEl.textContent = t("tag_helper");
        badgeEl.classList.add("helper-shimmer");
    } else if (owner) {
        badgeEl.textContent = t("tag_owner");
        badgeEl.classList.add("owner-shimmer");
    } else if (isFirst) {
        badgeEl.textContent = t("tag_first");
        badgeEl.classList.add("first-luminous-aura");
        if (avatarEl) avatarEl.classList.add("first-aura");
    } else {
        badgeEl.textContent = t("tag_newcomer");
        badgeEl.classList.add("newcomer-badge");
    }
}

function buildDefaultUsername(email, accounts) {
    const base = sanitizeUsername((email || "user").split("@")[0]) || "user";
    let candidate = base.length >= 3 ? base : (base + "_user").slice(0, 12);
    if (!isValidUsername(candidate)) candidate = "user_" + Math.floor(100 + Math.random() * 900);

    const taken = new Set(
        Object.values(accounts || {})
            .map(a => sanitizeUsername(a && a.username))
            .filter(Boolean)
    );
    if (!taken.has(candidate)) return candidate;
    for (let i = 1; i < 9999; i++) {
        const suffix = String(i);
        const trimmed = candidate.slice(0, Math.max(3, 24 - suffix.length)) + suffix;
        if (isValidUsername(trimmed) && !taken.has(trimmed)) return trimmed;
    }
    return "user_" + Date.now().toString().slice(-6);
}

function normalizeAccountRecord(acc, email, accounts) {
    const rec = acc && typeof acc === "object" ? acc : {};
    rec.email = (rec.email || email || "").toLowerCase();
    if (typeof rec.nickname !== "string" || !rec.nickname.trim()) {
        rec.nickname = rec.email.split("@")[0] || "User";
    }
    if (typeof rec.username !== "string" || !isValidUsername(rec.username)) {
        rec.username = buildDefaultUsername(rec.email, accounts);
    }
    if (!Array.isArray(rec.friends)) {
        rec.friends = [];
    }
    if (typeof rec.avatar !== "string") rec.avatar = "";
    if (typeof rec.banner !== "string") rec.banner = "";
    if (!Array.isArray(rec.friendRequests)) rec.friendRequests = [];
    if (!Array.isArray(rec.notifications)) rec.notifications = [];
    if (!Number.isFinite(Number(rec.sixtySevenAttempts))) rec.sixtySevenAttempts = 0;
    rec.sixtySevenAttempts = Math.max(0, Math.floor(Number(rec.sixtySevenAttempts) || 0));
    if (!Number.isFinite(Number(rec.sixtySevenBannedUntil))) rec.sixtySevenBannedUntil = 0;
    rec.sixtySevenBannedUntil = Math.max(0, Number(rec.sixtySevenBannedUntil) || 0);
    rec.sixtySevenAccountBanned = rec.sixtySevenAccountBanned === true;
    return rec;
}

let accountsLoadedFromServer = false;

function apiRequestSync(method, url, payload = null) {
    try {
        const xhr = new XMLHttpRequest();
        xhr.open(method, url, false);
        xhr.setRequestHeader("Content-Type", "application/json");
        xhr.send(payload === null ? null : JSON.stringify(payload));
        let data = {};
        try { data = xhr.responseText ? JSON.parse(xhr.responseText) : {}; } catch {}
        return { ok: xhr.status >= 200 && xhr.status < 300 && data.ok !== false, status: xhr.status, data };
    } catch (error) {
        return { ok: false, status: 0, data: {}, error };
    }
}

function stripAccountSecrets(accounts) {
    const clean = {};
    Object.entries(accounts || {}).forEach(([email, account]) => {
        const rec = { ...(account || {}) };
        delete rec.passwordHash;
        clean[email] = rec;
    });
    return clean;
}

function loadAccounts() {
    if (!accountsLoadedFromServer) {
        let legacy = {};
        try {
            const raw = localStorage.getItem(ACCOUNTS_STORAGE_KEY);
            const parsed = raw ? JSON.parse(raw) : null;
            if (parsed && typeof parsed === "object") legacy = parsed;
        } catch {}

        let remote = apiRequestSync("GET", "/api/accounts");
        let remoteAccounts = remote.ok && remote.data.accounts && typeof remote.data.accounts === "object"
            ? remote.data.accounts : {};

        // Переносим старые локальные аккаунты поштучно: существующие записи сервер не перезаписывает.
        if (remote.ok && Object.keys(legacy).length) {
            const migration = apiRequestSync("POST", "/api/accounts/migrate", {
                accounts: legacy,
                current_email: (localStorage.getItem(CURRENT_USER_KEY) || "").trim().toLowerCase()
            });
            if (migration.ok) {
                try { localStorage.setItem(ACCOUNTS_STORAGE_KEY, JSON.stringify(stripAccountSecrets(legacy))); } catch {}
                remote = apiRequestSync("GET", "/api/accounts");
                remoteAccounts = remote.ok && remote.data.accounts && typeof remote.data.accounts === "object"
                    ? remote.data.accounts : {};
            }
        }

        if (remote.ok) {
            memoryAccounts = remoteAccounts;
        } else if (Object.keys(memoryAccounts || {}).length === 0) {
            memoryAccounts = legacy;
        }
        accountsLoadedFromServer = true;
    }

    const obj = memoryAccounts && typeof memoryAccounts === "object" ? memoryAccounts : {};
    let changed = false;
    Object.keys(obj).forEach(k => {
        const before = JSON.stringify(obj[k]);
        obj[k] = normalizeAccountRecord(obj[k], k, obj);
        delete obj[k].passwordHash;
        if (JSON.stringify(obj[k]) !== before) changed = true;
    });
    memoryAccounts = obj;
    if (changed) saveAccounts(obj);
    return obj;
}

function saveAccounts(accounts) {
    memoryAccounts = stripAccountSecrets(accounts);
    accountsLoadedFromServer = true;
    try {
        localStorage.setItem(ACCOUNTS_STORAGE_KEY, JSON.stringify(memoryAccounts));
    } catch {}
    if (loadCurrentUserEmail()) {
        apiRequestSync("POST", "/api/accounts/save", { accounts: memoryAccounts });
    }
}

function loadCurrentUserEmail() {
    try {
        const email = (localStorage.getItem(CURRENT_USER_KEY) || "").trim().toLowerCase();
        if (email) {
            memoryCurrentUser = email;
            return email;
        }
    } catch {}
    return memoryCurrentUser;
}

function setCurrentUserEmail(email) {
    memoryCurrentUser = (email || "").toLowerCase();
    try {
        if (memoryCurrentUser) localStorage.setItem(CURRENT_USER_KEY, memoryCurrentUser);
        else localStorage.removeItem(CURRENT_USER_KEY);
    } catch {}
}

function isOwnerEmail(email) {
    return (email || "").trim().toLowerCase() === OWNER_EMAIL.toLowerCase();
}

function hasOwnerAccountAccess() {
    return isOwnerEmail(loadCurrentUserEmail());
}

async function hashPassword(password) {
    const cleanPwd = String(password || "");
    const enc = new TextEncoder().encode("timluck-user-pwd:" + cleanPwd);
    const buf = await crypto.subtle.digest("SHA-256", enc);
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

let authMode = "login";
let authPendingEmail = "";

const authModal = document.getElementById("auth-modal");
const disclaimerModal = document.getElementById("disclaimer-modal");
const friendProfileModal = document.getElementById("friend-profile-modal");

function setAuthMode(mode) {
    authMode = mode === "register" ? "register" : "login";
    document.getElementById("mode-login-btn").classList.toggle("active", authMode === "login");
    document.getElementById("mode-register-btn").classList.toggle("active", authMode === "register");
    setTextSafe("auth-error-email", "");
    setTextSafe("auth-error-password", "");
    backToEmailStep();
}

function backToEmailStep() {
    authPendingEmail = "";
    document.getElementById("auth-step-email").style.display = "flex";
    document.getElementById("auth-step-password").style.display = "none";
    setTextSafe("auth-error-password", "");
}

function openAuthModal(mode = "login") {
    authPendingEmail = "";
    apiRequestSync("POST", "/api/logout", {});
    setCurrentUserEmail("");
    setAuthMode(mode);
    document.getElementById("auth-email-input").value = "";
    document.getElementById("auth-password-input").value = "";
    document.getElementById("auth-password-confirm").value = "";
    setTextSafe("auth-error-email", "");
    setTextSafe("auth-error-password", "");
    authModal.classList.remove("hidden");
}

function closeAuthModal() {
    memoryAuthSeen = true;
    try {
        localStorage.setItem(AUTH_SEEN_KEY, "1");
    } catch {}
    authModal.classList.add("hidden");
}

function submitEmailStep() {
    const emailInput = document.getElementById("auth-email-input");
    const email = (emailInput.value || "").trim().toLowerCase();

    if (!email) {
        setTextSafe("auth-error-email", t("err_email_empty"));
        return;
    }
    if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) {
        setTextSafe("auth-error-email", t("err_email_invalid"));
        return;
    }

    const accounts = loadAccounts();
    const exists = Boolean(accounts[email]);

    if (authMode === "login" && !exists) {
        setTextSafe("auth-error-email", t("err_account_not_found"));
        return;
    }
    if (authMode === "register" && exists) {
        setTextSafe("auth-error-email", t("err_account_exists"));
        return;
    }

    setTextSafe("auth-error-email", "");
    authPendingEmail = email;
    setTextSafe("auth-chosen-email", email);

    const pwdInput = document.getElementById("auth-password-input");
    const confirmWrap = document.getElementById("auth-confirm-wrap");
    const confirmInput = document.getElementById("auth-password-confirm");

    pwdInput.value = "";
    confirmInput.value = "";
    setTextSafe("auth-error-password", "");

    if (authMode === "register") {
        setTextSafe("auth-password-label", t("auth_pwd_reg_lbl"));
        setPlaceholderSafe("auth-password-input", t("auth_pwd_create_ph"));
        confirmWrap.style.display = "flex";
        setTextSafe("auth-submit-btn", t("auth_reg_submit"));
    } else {
        setTextSafe("auth-password-label", t("auth_pwd_login_lbl"));
        setPlaceholderSafe("auth-password-input", t("auth_pwd_ph"));
        confirmWrap.style.display = "none";
        setTextSafe("auth-submit-btn", t("auth_login_submit"));
    }

    document.getElementById("auth-step-email").style.display = "none";
    document.getElementById("auth-step-password").style.display = "flex";
    pwdInput.focus();
}

function onAuthAccountChanged() {
    renderProfileUI();
    renderFriendsUI();
    renderNotifications();
    renderTankDevUI();
    enforceCurrentSixtySevenPenalty();
    if (!hasOwnerAccountAccess() && document.body.classList.contains("theme-tanks")) {
        selectTheme("christmas");
    }
}

async function submitPasswordStep() {
    const pwdInput = document.getElementById("auth-password-input");
    const confirmInput = document.getElementById("auth-password-confirm");
    const pwd = String(pwdInput.value || "");

    if (!authPendingEmail) {
        setTextSafe("auth-error-password", t("err_email_empty"));
        return;
    }
    if (pwd.length < 4) {
        setTextSafe("auth-error-password", t("err_pwd_short"));
        return;
    }
    if (authMode === "register" && pwd !== String(confirmInput.value || "")) {
        setTextSafe("auth-error-password", t("err_pwd_mismatch"));
        return;
    }

    const accounts = loadAccounts();
    const hash = await hashPassword(pwd);

    if (authMode === "register") {
        if (accounts[authPendingEmail]) {
            setTextSafe("auth-error-password", t("err_account_exists"));
            return;
        }
        const defaultNick = authPendingEmail.split("@")[0] || "User";
        const defaultUser = buildDefaultUsername(authPendingEmail, accounts);
        const newAccount = {
            email: authPendingEmail,
            nickname: defaultNick,
            username: defaultUser,
            friends: [],
            friendRequests: [],
            notifications: [],
            avatar: "",
            banner: "",
            sixtySevenAttempts: 0,
            sixtySevenBannedUntil: 0,
            sixtySevenAccountBanned: false
        };
        const response = apiRequestSync("POST", "/api/auth/register", {
            email: authPendingEmail,
            password_hash: hash,
            account: newAccount
        });
        if (!response.ok) {
            const error = response.data.error;
            setTextSafe("auth-error-password", error === "account_exists" ? t("err_account_exists") : error === "username_taken" ? t("err_username_taken") : (currentLang === "en" ? "Could not create account. Please try again." : "Не удалось создать аккаунт. Попробуйте ещё раз."));
            return;
        }
        memoryAccounts[authPendingEmail] = response.data.account || newAccount;
        accountsLoadedFromServer = true;
        setCurrentUserEmail(authPendingEmail);
        setTextSafe("auth-error-password", "");
        closeAuthModal();
        onAuthAccountChanged();
        return;
    }

    const response = apiRequestSync("POST", "/api/auth/login", {
        email: authPendingEmail,
        password_hash: hash
    });
    if (!response.ok) {
        setCurrentUserEmail("");
        setTextSafe("auth-error-password", t("err_pwd_wrong"));
        return;
    }

    memoryAccounts[authPendingEmail] = response.data.account;
    accountsLoadedFromServer = true;
    setCurrentUserEmail(authPendingEmail);
    setTextSafe("auth-error-password", "");
    closeAuthModal();
    onAuthAccountChanged();
}

function logoutAccount() {
    apiRequestSync("POST", "/api/logout", {});
    setCurrentUserEmail("");
    closeFriendProfileModal();
    onAuthAccountChanged();
}

function triggerAvatarPicker() {
    if (!loadCurrentUserEmail()) return;
    document.getElementById("avatar-file-input").click();
}

function handleAvatarUpload(event) {
    const file = event.target.files && event.target.files[0];
    event.target.value = "";
    if (!file) return;

    const email = loadCurrentUserEmail();
    if (!email) return;

    const reader = new FileReader();
    reader.onload = () => {
        const dataUrl = String(reader.result || "");
        if (!dataUrl.startsWith("data:image/")) return;
        const accounts = loadAccounts();
        if (!accounts[email]) return;
        accounts[email].avatar = dataUrl;
        saveAccounts(accounts);
        renderProfileUI();
    };
    reader.readAsDataURL(file);
}

function removeAvatar() {
    const email = loadCurrentUserEmail();
    if (!email) return;
    const accounts = loadAccounts();
    if (!accounts[email]) return;
    accounts[email].avatar = "";
    saveAccounts(accounts);
    renderProfileUI();
}

function triggerBannerPicker() {
    if (!loadCurrentUserEmail()) return;
    document.getElementById("banner-file-input").click();
}

function handleBannerUpload(event) {
    const file = event.target.files && event.target.files[0];
    event.target.value = "";
    if (!file) return;

    const email = loadCurrentUserEmail();
    if (!email) return;

    const reader = new FileReader();
    reader.onload = () => {
        const dataUrl = String(reader.result || "");
        if (!dataUrl.startsWith("data:image/")) return;
        const accounts = loadAccounts();
        if (!accounts[email]) return;
        accounts[email].banner = dataUrl;
        saveAccounts(accounts);
        renderProfileUI();
    };
    reader.readAsDataURL(file);
}

function removeBanner() {
    const email = loadCurrentUserEmail();
    if (!email) return;
    const accounts = loadAccounts();
    if (!accounts[email]) return;
    accounts[email].banner = "";
    saveAccounts(accounts);
    renderProfileUI();
}

function saveProfileNickAndUsername() {
    const email = loadCurrentUserEmail();
    const fb = document.getElementById("profile-tg-feedback");
    if (!email) {
        if (fb) {
            fb.className = "note-error-text";
            fb.textContent = t("err_need_login_friends");
        }
        return;
    }

    const accounts = loadAccounts();
    const acc = accounts[email];
    if (!acc) return;

    const nickInput = document.getElementById("profile-nick-input");
    const userInput = document.getElementById("profile-username-input");

    const nextNick = (nickInput.value || "").trim() || acc.email.split("@")[0] || "User";
    const cleanUser = sanitizeUsername(userInput.value || "");

    if (!isValidUsername(cleanUser)) {
        if (fb) {
            fb.className = "note-error-text";
            fb.textContent = t("err_invalid_username");
        }
        return;
    }

    const takenByOther = Object.entries(accounts).some(([otherEmail, otherAcc]) => {
        if (otherEmail === email) return false;
        return sanitizeUsername(otherAcc && otherAcc.username) === cleanUser;
    });

    if (takenByOther) {
        if (fb) {
            fb.className = "note-error-text";
            fb.textContent = t("err_username_taken");
        }
        return;
    }

    acc.nickname = nextNick;
    acc.username = cleanUser;
    saveAccounts(accounts);

    if (fb) {
        fb.className = "auth-ok";
        fb.textContent = t("ok_profile_saved");
    }
    renderProfileUI();
    renderFriendsUI();
}

function addFriendByUsername() {
    const email = loadCurrentUserEmail();
    const fb = document.getElementById("friend-feedback");
    if (!email) {
        if (fb) { fb.className = "note-error-text"; fb.textContent = t("err_need_login_friends"); }
        return;
    }
    const accounts = loadAccounts();
    const acc = accounts[email];
    if (!acc) return;
    const input = document.getElementById("friend-username-input");
    const targetUser = sanitizeUsername(input.value || "");
    if (!isValidUsername(targetUser)) {
        if (fb) { fb.className = "note-error-text"; fb.textContent = t("err_invalid_username"); }
        return;
    }
    if (sanitizeUsername(acc.username) === targetUser) {
        if (fb) { fb.className = "note-error-text"; fb.textContent = t("err_friend_self"); }
        return;
    }
    const foundEntry = Object.entries(accounts).find(([, otherAcc]) => sanitizeUsername(otherAcc && otherAcc.username) === targetUser);
    if (!foundEntry) {
        if (fb) { fb.className = "note-error-text"; fb.textContent = t("err_friend_not_found"); }
        return;
    }
    const [friendEmail, friendAcc] = foundEntry;
    if (!Array.isArray(acc.friends)) acc.friends = [];
    if (acc.friends.includes(friendEmail)) {
        if (fb) { fb.className = "note-error-text"; fb.textContent = t("err_friend_exists"); }
        return;
    }
    if (!Array.isArray(friendAcc.friendRequests)) friendAcc.friendRequests = [];
    if (friendAcc.friendRequests.some(r => r.from === email && r.status === "pending")) {
        if (fb) { fb.className = "note-error-text"; fb.textContent = t("friend_request_sent"); }
        return;
    }
    friendAcc.friendRequests.push({ id: `${email}_${Date.now()}`, from: email, status: "pending", createdAt: Date.now() });
    if (!Array.isArray(friendAcc.notifications)) friendAcc.notifications = [];
    friendAcc.notifications.unshift({ id: `request_${email}_${Date.now()}`, type: "friend_request", from: email, read: false, createdAt: Date.now() });
    saveAccounts(accounts);
    input.value = "";
    if (fb) { fb.className = "auth-ok"; fb.textContent = `${friendAcc.nickname || targetUser} (@${targetUser}) — ${t("friend_request_sent")}`; }
    renderNotifications();
    renderFriendsUI();
    renderProfileUI();
}

function toggleNotifications() {
    const panel = document.getElementById("notifications-panel");
    if (!panel) return;
    panel.classList.toggle("hidden");
    if (!panel.classList.contains("hidden")) renderNotifications();
}

function respondFriendRequest(requestId, approve) {
    const email = loadCurrentUserEmail();
    if (!email) return;
    const accounts = loadAccounts();
    const acc = accounts[email];
    if (!acc || !Array.isArray(acc.friendRequests)) return;
    const req = acc.friendRequests.find(r => r.id === requestId && r.status === "pending");
    if (!req) return;
    const sender = accounts[req.from];
    req.status = approve ? "accepted" : "rejected";
    if (approve && sender && req.from !== email) {
        if (!Array.isArray(acc.friends)) acc.friends = [];
        if (!Array.isArray(sender.friends)) sender.friends = [];
        if (!acc.friends.includes(req.from)) acc.friends.push(req.from);
        if (!sender.friends.includes(email)) sender.friends.push(email);
    }
    if (sender) {
        if (!Array.isArray(sender.notifications)) sender.notifications = [];
        sender.notifications.unshift({ id: `result_${requestId}`, type: approve ? "friend_accepted" : "friend_rejected", from: email, read: false, createdAt: Date.now() });
    }
    if (!Array.isArray(acc.notifications)) acc.notifications = [];
    acc.notifications = acc.notifications.filter(n => !(n.type === "friend_request" && n.from === req.from));
    saveAccounts(accounts);
    renderNotifications();
    renderFriendsUI();
    renderProfileUI();
}

function renderNotifications() {
    const list = document.getElementById("notifications-list");
    const badge = document.getElementById("notifications-badge");
    if (!list || !badge) return;
    const email = loadCurrentUserEmail();
    const accounts = loadAccounts();
    const acc = email ? accounts[email] : null;
    const pending = acc && Array.isArray(acc.friendRequests) ? acc.friendRequests.filter(r => r.status === "pending") : [];
    const notes = acc && Array.isArray(acc.notifications) ? acc.notifications : [];
    const unread = pending.length + notes.filter(n => !n.read).length;
    badge.textContent = unread > 99 ? "99+" : String(unread);
    badge.style.display = unread ? "block" : "none";
    setTextSafe("notifications-heading", t("notifications_title"));
    if (!acc || (!pending.length && !notes.length)) {
        list.innerHTML = `<div class="notifications-empty">${escapeHtml(t("notifications_empty"))}</div>`;
        return;
    }
    const items = [];
    pending.forEach(req => {
        const from = accounts[req.from] || { nickname: req.from, username: "user" };
        items.push(`<div class="notification-item"><strong>${escapeHtml(from.nickname || req.from)}</strong> (@${escapeHtml(sanitizeUsername(from.username) || "user")}) ${escapeHtml(t("friend_request_received"))}<div class="notification-actions"><button type="button" onclick="respondFriendRequest('${escapeHtml(req.id)}', true)">${escapeHtml(t("approve"))}</button><button class="reject" type="button" onclick="respondFriendRequest('${escapeHtml(req.id)}', false)">${escapeHtml(t("reject"))}</button></div></div>`);
    });
    notes.forEach(n => {
        const from = accounts[n.from] || { nickname: n.from };
        const msg = n.type === "friend_accepted" ? t("friend_request_accepted") : n.type === "friend_rejected" ? t("friend_request_rejected") : "";
        if (msg) items.push(`<div class="notification-item">${escapeHtml(from.nickname || n.from)} — ${escapeHtml(msg)}</div>`);
    });
    list.innerHTML = items.length ? items.join("") : `<div class="notifications-empty">${escapeHtml(t("notifications_empty"))}</div>`;
    notes.forEach(n => n.read = true);
    saveAccounts(accounts);
}

function openFriendProfileModal(friendEmail) {
    const email = loadCurrentUserEmail();
    const accounts = loadAccounts();
    const myAcc = email ? accounts[email] : null;
    if (!myAcc || !Array.isArray(myAcc.friends) || !myAcc.friends.includes(friendEmail)) return;

    const fAcc = accounts[friendEmail] || {
        email: friendEmail,
        nickname: friendEmail.split("@")[0] || "User",
        username: "user",
        friends: [],
        avatar: "",
        banner: ""
    };

    inspectedFriendEmail = friendEmail;

    const nick = fAcc.nickname || friendEmail.split("@")[0] || "User";
    const uname = sanitizeUsername(fAcc.username) || "user";
    const friendsCount = Array.isArray(fAcc.friends) ? fAcc.friends.length : 0;

    setTextSafe("friend-modal-heading", t("friend_modal_title"));
    setTextSafe("friend-modal-banner-ph", t("banner_placeholder"));
    setTextSafe("friend-modal-nick", nick);
    setTextSafe("friend-modal-username", `@${uname}`);
    setTextSafe("friend-modal-friends-count", `${t("friends_count_prefix")} ${friendsCount}`);

    const roleBadge = document.getElementById("friend-modal-role");
    const avatarBox = document.getElementById("friend-modal-avatar");
    applyRoleBadgeStyle(roleBadge, avatarBox, friendEmail, uname);

    if (fAcc.avatar) {
        avatarBox.innerHTML = `<img src="${fAcc.avatar}" alt="Avatar">`;
    } else {
        avatarBox.textContent = nick.charAt(0).toUpperCase() || "👤";
    }

    const bannerImg = document.getElementById("friend-modal-banner-img");
    if (fAcc.banner) {
        bannerImg.src = fAcc.banner;
        bannerImg.classList.add("has-banner");
    } else {
        bannerImg.removeAttribute("src");
        bannerImg.classList.remove("has-banner");
    }

    const removeBtn = document.getElementById("friend-modal-remove-btn");
    removeBtn.textContent = t("remove_friend");
    removeBtn.onclick = () => {
        removeFriend(friendEmail);
        closeFriendProfileModal();
    };

    friendProfileModal.classList.remove("hidden");
}

function closeFriendProfileModal() {
    inspectedFriendEmail = "";
    friendProfileModal.classList.add("hidden");
}

function removeFriend(friendEmail) {
    const email = loadCurrentUserEmail();
    if (!email) return;
    const accounts = loadAccounts();
    const acc = accounts[email];
    if (!acc || !Array.isArray(acc.friends)) return;
    acc.friends = acc.friends.filter(e => e !== friendEmail);
    saveAccounts(accounts);
    renderFriendsUI();
    renderProfileUI();
}

function renderFriendsUI() {
    const listEl = document.getElementById("friends-list");
    if (!listEl) return;

    const email = loadCurrentUserEmail();
    const accounts = loadAccounts();
    const acc = email ? accounts[email] : null;

    if (!acc || !Array.isArray(acc.friends) || !acc.friends.length) {
        listEl.innerHTML = `<div class="notes-empty">${escapeHtml(t("no_friends"))}</div>`;
        return;
    }

    listEl.innerHTML = acc.friends.map(fEmail => {
        const fAcc = accounts[fEmail] || { email: fEmail, nickname: fEmail.split("@")[0], username: "user" };
        const nick = fAcc.nickname || fEmail.split("@")[0];
        const uname = sanitizeUsername(fAcc.username) || "user";
        const tagSuffix = isOwnerUsername(uname) ? ` · ${t("tag_owner")}` : (isHelperUsername(uname) ? ` · ${t("tag_helper")}` : (isFirstUsername(uname) ? ` · ${t("tag_first")}` : ""));
        return `
            <div class="friend-item">
                <div class="friend-item-info">
                    <span class="friend-item-nick">${escapeHtml(nick)}${escapeHtml(tagSuffix)}</span>
                    <span class="friend-item-use">@${escapeHtml(uname)}</span>
                </div>
                <div class="friend-item-actions">
                    <button class="friend-view-btn" type="button" onclick="openFriendProfileModal('${escapeHtml(fEmail)}')">${escapeHtml(t("open_friend_profile"))}</button>
                    <button class="note-delete-btn" type="button" onclick="removeFriend('${escapeHtml(fEmail)}')">${escapeHtml(t("remove_friend"))}</button>
                </div>
            </div>
        `;
    }).join("");
}

function renderProfileUI() {
    const email = loadCurrentUserEmail();
    const accounts = loadAccounts();
    const acc = email ? accounts[email] : null;

    const avatarBox = document.getElementById("profile-avatar-box");
    const bannerImg = document.getElementById("profile-banner-img");
    const roleBadge = document.getElementById("profile-role-badge");
    const profileLoggedIn = document.getElementById("profile-logged-in-actions");
    const profileGuest = document.getElementById("profile-guest-actions");
    const tgEditor = document.getElementById("profile-tg-editor");
    const settingsLoggedIn = document.getElementById("settings-logged-in-actions");
    const settingsGuest = document.getElementById("settings-guest-actions");

    if (acc) {
        const nick = acc.nickname || acc.email.split("@")[0] || "User";
        const uname = sanitizeUsername(acc.username) || "user";
        const friendsCount = Array.isArray(acc.friends) ? acc.friends.length : 0;

        setTextSafe("profile-display-name", nick);
        setTextSafe("profile-username-line", `@${uname}`);
        setTextSafe("profile-status-text", `${t("signed_in_status")}: ${acc.email}`);
        const banStatus = document.getElementById("profile-ban-status");
        if (banStatus) {
            banStatus.classList.remove("is-temporary", "is-permanent");
            if (acc.sixtySevenAccountBanned === true) {
                banStatus.textContent = t("profile_permanent_ban");
                banStatus.classList.add("is-permanent");
            } else if (Number(acc.sixtySevenBannedUntil) > Date.now()) {
                banStatus.textContent = t("profile_temporary_ban") + new Date(Number(acc.sixtySevenBannedUntil)).toLocaleString(currentLang === "en" ? "en-US" : "ru-RU");
                banStatus.classList.add("is-temporary");
            } else {
                banStatus.textContent = "";
                banStatus.style.display = "none";
            }
            if (acc.sixtySevenAccountBanned === true || Number(acc.sixtySevenBannedUntil) > Date.now()) {
                banStatus.style.display = "block";
            }
        }
        setTextSafe("profile-friends-pill", `${t("friends_count_prefix")} ${friendsCount}`);
        setTextSafe("settings-session-status", `${t("signed_in_status")}: ${acc.email} (@${uname})`);

        const nickInput = document.getElementById("profile-nick-input");
        const userInput = document.getElementById("profile-username-input");
        if (nickInput && document.activeElement !== nickInput) nickInput.value = nick;
        if (userInput && document.activeElement !== userInput) userInput.value = uname;

        applyRoleBadgeStyle(roleBadge, avatarBox, acc.email, uname);

        profileLoggedIn.style.display = "flex";
        profileGuest.style.display = "none";
        if (tgEditor) tgEditor.style.display = "flex";
        settingsLoggedIn.style.display = "flex";
        settingsGuest.style.display = "none";

        if (acc.avatar) {
            avatarBox.innerHTML = `<img src="${acc.avatar}" alt="Avatar">`;
        } else {
            avatarBox.textContent = nick.charAt(0).toUpperCase() || "👤";
        }

        if (acc.banner) {
            bannerImg.src = acc.banner;
            bannerImg.classList.add("has-banner");
        } else {
            bannerImg.removeAttribute("src");
            bannerImg.classList.remove("has-banner");
        }
    } else {
        setCurrentUserEmail("");
        avatarBox.textContent = "?";
        avatarBox.classList.remove("first-aura");
        bannerImg.removeAttribute("src");
        bannerImg.classList.remove("has-banner");

        roleBadge.textContent = t("tag_guest");
        roleBadge.classList.remove("owner-shimmer", "first-luminous-aura");
        roleBadge.classList.add("newcomer-badge");

        setTextSafe("profile-display-name", t("guest_name"));
        setTextSafe("profile-username-line", "@guest");
        setTextSafe("profile-status-text", t("guest_status"));
        const banStatus = document.getElementById("profile-ban-status");
        if (banStatus) { banStatus.textContent = ""; banStatus.classList.remove("is-temporary", "is-permanent"); banStatus.style.display = "none"; }
        setTextSafe("profile-friends-pill", `${t("friends_count_prefix")} 0`);
        setTextSafe("settings-session-status", t("guest_status"));

        profileLoggedIn.style.display = "none";
        profileGuest.style.display = "flex";
        if (tgEditor) tgEditor.style.display = "none";
        settingsLoggedIn.style.display = "none";
        settingsGuest.style.display = "flex";
    }
}

function closeDisclaimer() {
    // Закрываем стартовое окно и сразу оставляем доступ ко всему интерфейсу.
    // Авторизация остаётся доступна через разделы «Профиль» и «Настройки»,
    // но больше не перекрывает кнопки сразу после закрытия дисклеймера.
    if (disclaimerModal) disclaimerModal.classList.add("hidden");
}

disclaimerModal.addEventListener("click", event => {
    if (event.target === disclaimerModal) closeDisclaimer();
});

authModal.addEventListener("click", event => {
    if (event.target === authModal) closeAuthModal();
});

friendProfileModal.addEventListener("click", event => {
    if (event.target === friendProfileModal) closeFriendProfileModal();
});

// Таймерные переменные объявлены до applyTranslations(): функция вызывается при запуске страницы.
let timerRemaining = 300;
let timerInterval = null;

function applyTranslations() {
    document.documentElement.lang = currentLang;
    document.getElementById("lang-ru-btn").classList.toggle("active", currentLang === "ru");
    document.getElementById("lang-en-btn").classList.toggle("active", currentLang === "en");

    document.querySelectorAll("[data-t]").forEach(el => {
        const k = el.getAttribute("data-t");
        if (k) el.textContent = t(k);
    });

    const unit = t("preset_min");
    setTextSafe("preset-1-btn", `1 ${unit}`);
    setTextSafe("preset-3-btn", `3 ${unit}`);
    setTextSafe("preset-5-btn", `5 ${unit}`);
    setTextSafe("preset-10-btn", `10 ${unit}`);

    setTextSafe("dock-themes-label", t("dock_themes"));
    setTextSafe("dock-profile-label", t("dock_profile"));
    setTextSafe("dock-friends-label", t("dock_friends"));
    setTextSafe("dock-settings-label", t("dock_settings"));
    setTextSafe("corner-friends-label", t("corner_friends"));

    setTextSafe("timer-page-title", t("timer_title"));
    setTextSafe("timer-back-btn", t("to_calc"));
    setTextSafe("timer-min-label", t("minutes_label"));
    setTextSafe("timer-start-btn", t("start"));
    setTextSafe("timer-pause-btn", t("pause"));
    setTextSafe("timer-reset-btn", t("reset"));
    if (timerInterval === null && timerRemaining === getMinutesInput() * 60) {
        setTextSafe("timer-status", t("timer_ready"));
    }

    setTextSafe("notes-page-title", t("notes_title"));
    setTextSafe("notes-back-btn", t("to_calc"));
    setTextSafe("notes-lock-btn", t("lock_notes"));
    setTextSafe("notes-reset-pin-btn", t("reset_pin"));
    setTextSafe("pin-reset-vault-btn", t("reset_pin_full"));
    setPlaceholderSafe("note-title-input", t("note_title_ph"));
    setPlaceholderSafe("note-body-textarea", t("note_body_ph"));
    setTextSafe("note-add-btn", t("add_note"));

    setTextSafe("themes-page-title", t("themes_title"));
    setTextSafe("themes-colors-label", t("colors_label"));
    setTextSafe("themes-decorated-label", t("decorated_label"));
    setTextSafe("themes-back-btn", t("back"));
    setTextSafe("themes-fav-label", t("fav_label"));
    setTextSafe("tanks-theme-title", t("tanks_title"));
    setTextSafe("replay-tanks-btn", t("replay_btn"));
    setTextSafe("themes-snow-label", t("snow_label"));

    setTextSafe("profile-page-title", t("profile_title"));
    setTextSafe("profile-back-btn", t("back"));
    setTextSafe("profile-banner-placeholder", t("banner_placeholder"));
    setTextSafe("profile-nick-label", t("nick_label"));
    setPlaceholderSafe("profile-nick-input", t("nick_ph"));
    setTextSafe("profile-username-label", t("username_label"));
    setPlaceholderSafe("profile-username-input", t("username_ph"));
    setTextSafe("save-profile-tg-btn", t("save_tg_btn"));
    setTextSafe("upload-avatar-btn", t("upload_avatar"));
    setTextSafe("remove-avatar-btn", t("remove_avatar"));
    setTextSafe("upload-banner-btn", t("upload_banner"));
    setTextSafe("remove-banner-btn", t("remove_banner"));
    setTextSafe("profile-open-auth-btn", t("auth_open_btn"));

    setTextSafe("friends-page-title", t("friends_title"));
    setTextSafe("friends-back-btn", t("back"));
    setTextSafe("friend-add-label", t("friend_add_label"));
    setPlaceholderSafe("friend-username-input", t("username_ph"));
    setTextSafe("friend-add-btn", t("friend_add_btn"));

    setTextSafe("settings-page-title", t("settings_title"));
    setTextSafe("settings-back-btn", t("back"));
    setTextSafe("settings-lang-label", t("lang_label"));
    setTextSafe("settings-account-label", t("account_label"));
    setTextSafe("logout-btn", t("logout"));
    setTextSafe("open-auth-btn", t("auth_open_btn"));

    setTextSafe("auth-badge", t("auth_badge"));
    setTextSafe("auth-title", t("auth_heading"));
    setTextSafe("auth-subtitle", t("auth_sub"));
    setTextSafe("mode-login-btn", t("auth_tab_login"));
    setTextSafe("mode-register-btn", t("auth_tab_reg"));
    setTextSafe("auth-email-label", t("auth_email_lbl"));
    setTextSafe("auth-next-btn", t("auth_next"));
    setTextSafe("auth-change-email-btn", t("auth_change_email"));
    setTextSafe("auth-confirm-label", t("auth_pwd_confirm_lbl"));
    setTextSafe("auth-skip-btn", t("auth_skip"));

    setTextSafe("disc-badge", t("disc_badge"));
    setTextSafe("disc-title", t("disc_title"));
    setHtmlSafe("disc-text-1", t("disc_p1"));
    setHtmlSafe("disc-text-2",
        `${t("disc_p2")}<br><a class="disclaimer-email" href="mailto:wissarion0@gmail.com">wissarion0@gmail.com</a>`);
    setTextSafe("disc-ok-btn", t("disc_ok"));

    renderTankDevUI();
    renderProfileUI();
    renderFriendsUI();
    renderNotifications();
    if (inspectedFriendEmail && !friendProfileModal.classList.contains("hidden")) {
        openFriendProfileModal(inspectedFriendEmail);
    }
    const headingText = getHeadingText(activePage);
    setTextSafe("page-heading", headingText);
    document.title = headingText;

    if (activePage === "notes") {
        if (notesUnlocked) renderNotesList();
        else syncNotesView();
    }
}

function setLanguage(lang) {
    currentLang = lang === "en" ? "en" : "ru";
    memoryLang = currentLang;
    try {
        localStorage.setItem(LANG_STORAGE_KEY, currentLang);
    } catch {}
    applyTranslations();
}

function randomizeDropOffsets() {
    const items = document.querySelectorAll(".drop-item");
    items.forEach((el, idx) => {
        const rect = el.getBoundingClientRect();
        const maxFall = Math.max(120, window.innerHeight - rect.bottom - 12);
        const fallY = Math.round(maxFall * (0.75 + Math.random() * 0.25));
        const driftX = Math.round(Math.random() * 80 - 40);
        const rot = Math.round(Math.random() * 44 - 22);
        const delay = idx === 0 ? 0 : Math.round(110 + Math.random() * 420);
        const returnDelay = Math.round(Math.random() * 200);

        el.style.setProperty("--drop-x", driftX + "px");
        el.style.setProperty("--drop-y", fallY + "px");
        el.style.setProperty("--drop-rot", rot + "deg");
        el.style.setProperty("--drop-delay", delay + "ms");
        el.style.setProperty("--return-delay", returnDelay + "ms");
    });
}

function toggleFallDown() {
    if (!document.body.classList.contains("is-fallen")) {
        randomizeDropOffsets();
        requestAnimationFrame(() => document.body.classList.add("is-fallen"));
    } else {
        document.body.classList.remove("is-fallen");
    }
}

window.addEventListener("resize", () => {
    if (document.body.classList.contains("is-fallen")) randomizeDropOffsets();
});

let activePage = "calculator";
let transitionTimer = null;

function readSavedSnowEnabled() {
    try {
        const saved = localStorage.getItem(SNOW_STORAGE_KEY);
        if (saved === "false") return false;
        if (saved === "true") return true;
    } catch {}
    return true;
}

function readSavedTheme(canUseTanks) {
    try {
        const saved = (localStorage.getItem(THEME_STORAGE_KEY) || "").trim();
        if (ALLOWED_THEMES.includes(saved)) {
            if (saved === "tanks" && !canUseTanks) return "christmas";
            return saved;
        }
    } catch {}
    return canUseTanks ? "tanks" : "christmas";
}

let snowEnabled = readSavedSnowEnabled();

const PAGE_ANIM_CLASSES = [
    "active",
    "anim-in-right",
    "anim-in-left",
    "anim-in-up",
    "anim-in-down",
    "anim-out-left",
    "anim-out-right",
    "anim-out-up",
    "anim-out-down"
];

function clearPageAnimClasses(el) {
    el.classList.remove(...PAGE_ANIM_CLASSES);
}

function getPageElement(pageName) {
    if (pageName === "timer") return document.getElementById("page-timer");
    if (pageName === "notes") return document.getElementById("page-notes");
    if (pageName === "themes") return document.getElementById("page-themes");
    if (pageName === "profile") return document.getElementById("page-profile");
    if (pageName === "friends") return document.getElementById("page-friends");
    if (pageName === "settings") return document.getElementById("page-settings");
    return document.getElementById("page-calculator");
}

function getHeadingText(pageName) {
    const isXmas = document.body.classList.contains("theme-christmas");
    const isFlowers = document.body.classList.contains("theme-flowers");
    const isNeon = document.body.classList.contains("theme-neon");
    const isFrost = document.body.classList.contains("theme-frost");
    let prefix = "";
    let suffix = "";
    if (snowEnabled) {
        if (isXmas) { prefix = "🎄 "; suffix = " 🎄"; }
        else if (isFlowers) { prefix = "🌸 "; suffix = " 🌸"; }
        else if (isNeon) { prefix = "🌌 "; suffix = " 🌌"; }
        else if (isFrost) { prefix = "❄️ "; suffix = " ❄️"; }
        else { prefix = "❄ "; suffix = " ❄"; }
    }
    if (pageName === "timer") return `${prefix}${t("title_timer")}${suffix}`;
    if (pageName === "notes") return `${prefix}${t("title_notes")}${suffix}`;
    if (pageName === "themes") return `${prefix}${t("title_themes")}${suffix}`;
    if (pageName === "profile") return `${prefix}${t("title_profile")}${suffix}`;
    if (pageName === "friends") return `${prefix}${t("title_friends")}${suffix}`;
    if (pageName === "settings") return `${prefix}${t("title_settings")}${suffix}`;
    return `${prefix}${t("title_calc")}${suffix}`;
}

function navigateTo(targetPage, direction = "right") {
    if (targetPage === activePage) return;

    const currentEl = getPageElement(activePage);
    const nextEl = getPageElement(targetPage);
    const dockThemesBtn = document.getElementById("themes-dock-btn");
    const dockProfileBtn = document.getElementById("profile-dock-btn");
    const dockFriendsBtn = document.getElementById("friends-dock-btn");
    const cornerFriendsBtn = document.getElementById("corner-friends-btn");
    const dockSettingsBtn = document.getElementById("settings-dock-btn");

    if (transitionTimer) {
        clearTimeout(transitionTimer);
        transitionTimer = null;
    }

    document.querySelectorAll(".page-view").forEach(page => {
        if (page !== currentEl && page !== nextEl) clearPageAnimClasses(page);
    });

    let outClass = "anim-out-left";
    let inClass = "anim-in-right";

    if (direction === "left") {
        outClass = "anim-out-right";
        inClass = "anim-in-left";
    } else if (direction === "up") {
        outClass = "anim-out-up";
        inClass = "anim-in-up";
    } else if (direction === "down") {
        outClass = "anim-out-down";
        inClass = "anim-in-down";
    }

    clearPageAnimClasses(currentEl);
    currentEl.classList.add(outClass);

    clearPageAnimClasses(nextEl);
    void nextEl.offsetWidth;
    nextEl.classList.add(inClass);

    activePage = targetPage;

    const headingText = getHeadingText(targetPage);
    setTextSafe("page-heading", headingText);
    document.title = headingText;
    dockThemesBtn.classList.toggle("active-page", targetPage === "themes");
    dockProfileBtn.classList.toggle("active-page", targetPage === "profile");
    dockFriendsBtn.classList.toggle("active-page", targetPage === "friends");
    cornerFriendsBtn.classList.toggle("active-page", targetPage === "friends");
    dockSettingsBtn.classList.toggle("active-page", targetPage === "settings");

    if (targetPage === "notes") syncNotesView();
    if (targetPage === "profile" || targetPage === "settings") renderProfileUI();
    if (targetPage === "friends") renderFriendsUI();
    if (targetPage === "themes") renderTankDevUI();

    transitionTimer = setTimeout(() => {
        clearPageAnimClasses(currentEl);
        clearPageAnimClasses(nextEl);
        nextEl.classList.add("active");
        if (document.body.classList.contains("is-fallen")) randomizeDropOffsets();
    }, 420);
}

function openThemesPage() {
    if (activePage === "themes") navigateTo("calculator", "down");
    else navigateTo("themes", "up");
}

function openProfilePage() {
    if (activePage === "profile") navigateTo("calculator", "down");
    else navigateTo("profile", "up");
}

function openFriendsPage() {
    if (activePage === "friends") navigateTo("calculator", "down");
    else navigateTo("friends", "up");
}

function openSettingsPage() {
    if (activePage === "settings") navigateTo("calculator", "down");
    else navigateTo("settings", "up");
}

function handleArrow(direction) {
    if (activePage === "themes" || activePage === "profile" || activePage === "friends" || activePage === "settings") {
        navigateTo("calculator", direction);
        return;
    }
    const order = ["calculator", "timer", "notes"];
    const idx = order.indexOf(activePage);
    if (idx === -1) {
        navigateTo("calculator", direction);
        return;
    }
    const nextIdx = direction === "right"
        ? (idx + 1) % order.length
        : (idx - 1 + order.length) % order.length;
    navigateTo(order[nextIdx], direction);
}

const NOTES_PIN_HASH_KEY = "timluck_notes_pin_hash_v1";
const NOTES_DATA_KEY = "timluck_notes_items_v1";
const PIN_LENGTH = 4;

let notesUnlocked = false;
let pinBuffer = "";
let pinDraftFirst = "";
let pinMode = "unlock";
let pinBusy = false;

async function hashPin(pin) {
    const enc = new TextEncoder().encode("timluck-pin:" + pin);
    const buf = await crypto.subtle.digest("SHA-256", enc);
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function loadNotes() {
    try {
        const raw = localStorage.getItem(NOTES_DATA_KEY);
        const parsed = raw ? JSON.parse(raw) : [];
        return Array.isArray(parsed) ? parsed : [];
    } catch {
        return [];
    }
}

function saveNotes(items) {
    try {
        localStorage.setItem(NOTES_DATA_KEY, JSON.stringify(items));
    } catch {}
}

function renderPinDots() {
    const dots = document.querySelectorAll("#pin-dots .pin-dot");
    dots.forEach((dot, idx) => dot.classList.toggle("filled", idx < pinBuffer.length));
}

function triggerPinError(message) {
    const dotsWrap = document.getElementById("pin-dots");
    setTextSafe("pin-error", message);
    dotsWrap.classList.remove("shake");
    void dotsWrap.offsetWidth;
    dotsWrap.classList.add("shake");
    pinBusy = true;
    setTimeout(() => {
        pinBuffer = "";
        renderPinDots();
        pinBusy = false;
    }, 360);
}

function syncNotesView() {
    let hasPin = false;
    try {
        hasPin = Boolean(localStorage.getItem(NOTES_PIN_HASH_KEY));
    } catch {}
    const pinBox = document.getElementById("note-pin-box");
    const vaultBox = document.getElementById("notes-vault");
    const resetBtn = document.getElementById("pin-reset-vault-btn");

    setTextSafe("note-form-error", "");
    setTextSafe("pin-error", "");
    pinBuffer = "";
    pinDraftFirst = "";
    pinBusy = false;
    renderPinDots();

    if (!hasPin) {
        notesUnlocked = false;
        pinMode = "create";
        pinBox.style.display = "flex";
        vaultBox.style.display = "none";
        resetBtn.style.display = "none";
        setTextSafe("pin-heading", currentLang === "en" ? "Create a PIN" : "Создайте PIN-код");
        setTextSafe("pin-sub", currentLang === "en" ? "Set a 4-digit PIN to protect your notes." : "Придумайте 4-значный PIN-код для доступа к заметкам.");
        return;
    }

    if (!notesUnlocked) {
        pinMode = "unlock";
        pinBox.style.display = "flex";
        vaultBox.style.display = "none";
        resetBtn.style.display = "block";
        setTextSafe("pin-heading", currentLang === "en" ? "Enter PIN" : "Введите PIN-код");
        setTextSafe("pin-sub", currentLang === "en" ? "Notes are locked with a 4-digit PIN." : "Доступ к заметкам защищён 4-значным PIN-кодом.");
        return;
    }

    pinBox.style.display = "none";
    vaultBox.style.display = "flex";
    renderNotesList();
}

function clearPinInput() {
    if (pinBusy) return;
    pinBuffer = "";
    setTextSafe("pin-error", "");
    renderPinDots();
}

function backspacePinDigit() {
    if (pinBusy || !pinBuffer.length) return;
    pinBuffer = pinBuffer.slice(0, -1);
    setTextSafe("pin-error", "");
    renderPinDots();
}

async function pressPinDigit(digit) {
    if (pinBusy || notesUnlocked) return;
    if (!/^[0-9]$/.test(digit)) return;
    if (pinBuffer.length >= PIN_LENGTH) return;

    pinBuffer += digit;
    setTextSafe("pin-error", "");
    renderPinDots();

    if (pinBuffer.length < PIN_LENGTH) return;

    if (pinMode === "create") {
        pinDraftFirst = pinBuffer;
        pinBusy = true;
        setTimeout(() => {
            pinBuffer = "";
            pinMode = "confirm";
            setTextSafe("pin-heading", currentLang === "en" ? "Repeat PIN" : "Повторите PIN-код");
            setTextSafe("pin-sub", currentLang === "en" ? "Enter the same 4 digits again." : "Введите те же 4 цифры ещё раз для подтверждения.");
            renderPinDots();
            pinBusy = false;
        }, 200);
        return;
    }

    if (pinMode === "confirm") {
        if (pinBuffer !== pinDraftFirst) {
            pinDraftFirst = "";
            pinMode = "create";
            syncNotesView();
            triggerPinError(currentLang === "en" ? "PINs do not match." : "PIN-коды не совпали.");
            return;
        }
        pinBusy = true;
        const h = await hashPin(pinBuffer);
        try { localStorage.setItem(NOTES_PIN_HASH_KEY, h); } catch {}
        pinBuffer = "";
        pinDraftFirst = "";
        notesUnlocked = true;
        pinBusy = false;
        syncNotesView();
        return;
    }

    if (pinMode === "unlock") {
        let storedHash = "";
        try { storedHash = localStorage.getItem(NOTES_PIN_HASH_KEY) || ""; } catch {}
        if (!storedHash) {
            syncNotesView();
            return;
        }
        pinBusy = true;
        const enteredHash = await hashPin(pinBuffer);
        if (enteredHash === storedHash) {
            pinBuffer = "";
            notesUnlocked = true;
            pinBusy = false;
            syncNotesView();
        } else {
            pinBusy = false;
            triggerPinError(currentLang === "en" ? "Wrong PIN." : "Неверный PIN-код.");
        }
    }
}

function lockNotes() {
    notesUnlocked = false;
    syncNotesView();
}

function resetNotesVault() {
    try {
        localStorage.removeItem(NOTES_PIN_HASH_KEY);
        localStorage.removeItem(NOTES_DATA_KEY);
    } catch {}
    notesUnlocked = false;
    syncNotesView();
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}

function addNote() {
    if (!notesUnlocked) return;
    const titleEl = document.getElementById("note-title-input");
    const bodyEl = document.getElementById("note-body-textarea");

    const title = titleEl.value.trim();
    const body = bodyEl.value.trim();

    if (!title && !body) {
        setTextSafe("note-form-error", currentLang === "en" ? "Enter a title or note text." : "Введите заголовок или текст заметки.");
        return;
    }

    const items = loadNotes();
    items.unshift({
        id: String(Date.now()) + "_" + Math.random().toString(36).slice(2, 7),
        title: title || (currentLang === "en" ? "Untitled" : "Без заголовка"),
        body,
        date: new Date().toLocaleString(currentLang === "en" ? "en-US" : "ru-RU", {
            day: "2-digit",
            month: "2-digit",
            hour: "2-digit",
            minute: "2-digit"
        })
    });

    saveNotes(items);
    titleEl.value = "";
    bodyEl.value = "";
    setTextSafe("note-form-error", "");
    renderNotesList();
}

function deleteNote(id) {
    if (!notesUnlocked) return;
    const items = loadNotes().filter(n => n.id !== id);
    saveNotes(items);
    renderNotesList();
}

function renderNotesList() {
    const listEl = document.getElementById("notes-list");
    const items = loadNotes();
    if (!items.length) {
        listEl.innerHTML = `<div class="notes-empty">${escapeHtml(t("no_notes"))}</div>`;
        return;
    }
    listEl.innerHTML = items.map(item => `
        <div class="note-item">
            <div class="note-item-head">
                <span class="note-item-title">${escapeHtml(item.title)}</span>
                <button class="note-delete-btn" type="button" onclick="deleteNote('${escapeHtml(item.id)}')">${escapeHtml(t("delete_note"))}</button>
            </div>
            ${item.body ? `<div class="note-item-text">${escapeHtml(item.body)}</div>` : ""}
            <div class="note-item-date">${escapeHtml(item.date || "")}</div>
        </div>
    `).join("");
}

function canAccessTanksTheme() {
    return hasOwnerAccountAccess();
}

function renderTankDevUI() {
    const allowed = canAccessTanksTheme();
    const claimBtn = document.getElementById("claim-tanks-btn");
    setTextSafe("tank-dev-badge", t("dev_badge"));
    setTextSafe("claim-tanks-btn", t("open_theme"));

    if (allowed) {
        setTextSafe("tank-dev-desc", t("dev_desc_unlocked"));
        if (claimBtn) claimBtn.disabled = false;
    } else {
        setTextSafe("tank-dev-desc", t("dev_desc_locked"));
        if (claimBtn) claimBtn.disabled = true;
    }
}

function triggerSnowmanRollout() {
    const snowmanEl = document.getElementById("christmas-snowman-img");
    const treeEl = document.getElementById("christmas-tree-img");
    if (treeEl) {
        treeEl.classList.remove("ready");
        void treeEl.offsetWidth;
        requestAnimationFrame(() => treeEl.classList.add("ready"));
    }
    if (!snowmanEl) return;
    snowmanEl.classList.remove("arrived");
    void snowmanEl.offsetWidth;
    requestAnimationFrame(() => snowmanEl.classList.add("arrived"));
}

function triggerFlowersRollout() {
    document.querySelectorAll(".flower-blossom").forEach(flower => {
        flower.classList.remove("arrived");
        void flower.offsetWidth;
        requestAnimationFrame(() => flower.classList.add("arrived"));
    });
}

function triggerTanksRollout() {
    if (document.body.classList.contains("theme-christmas")) {
        triggerSnowmanRollout();
        return;
    }
    if (document.body.classList.contains("theme-flowers")) {
        triggerFlowersRollout();
        return;
    }
    if (!canAccessTanksTheme()) return;
    const tankEl = document.getElementById("big-tank-img");
    if (!tankEl) return;
    tankEl.classList.remove("arrived");
    void tankEl.offsetWidth;
    requestAnimationFrame(() => tankEl.classList.add("arrived"));
}

function activateTanksIfOwner() {
    if (!canAccessTanksTheme()) return;
    selectTheme("tanks");
}

function selectTheme(themeName) {
    if (themeName === "tanks" && !canAccessTanksTheme()) themeName = "christmas";
    if (!ALLOWED_THEMES.includes(themeName)) themeName = "christmas";

    try {
        localStorage.setItem(THEME_STORAGE_KEY, themeName);
    } catch {}

    document.body.classList.remove(
        "theme-dark", "theme-light", "theme-purple", "theme-blue",
        "theme-emerald", "theme-sunset", "theme-lavender", "theme-amber",
        "theme-flowers", "theme-christmas", "theme-neon", "theme-frost", "theme-tanks",
        "theme-school", "theme-space", "theme-forest", "theme-ocean", "theme-autumn", "theme-spring", "theme-tropical", "theme-aurora", "theme-desert", "theme-mountain", "theme-underwater", "theme-volcano", "theme-meadow", "theme-cherry"
    );
    if (themeName !== "default") document.body.classList.add(`theme-${themeName}`);
    document.querySelectorAll(".theme-option-btn[data-theme]").forEach(btn => {
        btn.classList.toggle("active", btn.dataset.theme === themeName);
    });
    const headingText = getHeadingText(activePage);
    setTextSafe("page-heading", headingText);
    document.title = headingText;

    const tankEl = document.getElementById("big-tank-img");
    const snowmanEl = document.getElementById("christmas-snowman-img");
    const treeEl = document.getElementById("christmas-tree-img");

    if (themeName === "tanks") {
        if (snowmanEl) snowmanEl.classList.remove("arrived");
        if (treeEl) treeEl.classList.remove("ready");
        document.querySelectorAll(".flower-blossom").forEach(f => f.classList.remove("arrived"));
        triggerTanksRollout();
    } else if (themeName === "christmas") {
        if (tankEl) tankEl.classList.remove("arrived");
        document.querySelectorAll(".flower-blossom").forEach(f => f.classList.remove("arrived"));
        triggerSnowmanRollout();
    } else if (themeName === "flowers") {
        if (tankEl) tankEl.classList.remove("arrived");
        if (snowmanEl) snowmanEl.classList.remove("arrived");
        if (treeEl) treeEl.classList.remove("ready");
        triggerFlowersRollout();
    } else {
        if (tankEl) tankEl.classList.remove("arrived");
        if (snowmanEl) snowmanEl.classList.remove("arrived");
        if (treeEl) treeEl.classList.remove("ready");
        document.querySelectorAll(".flower-blossom").forEach(f => f.classList.remove("arrived"));
    }
}

function setSnowEnabled(enabled) {
    snowEnabled = Boolean(enabled);
    try {
        localStorage.setItem(SNOW_STORAGE_KEY, String(snowEnabled));
    } catch {}
    document.body.classList.toggle("no-snow", !snowEnabled);
    document.getElementById("snow-on-btn").classList.toggle("active", snowEnabled);
    document.getElementById("snow-off-btn").classList.toggle("active", !snowEnabled);
    const headingText = getHeadingText(activePage);
    setTextSafe("page-heading", headingText);
    document.title = headingText;
}

setSnowEnabled(snowEnabled);
selectTheme(readSavedTheme(canAccessTanksTheme()));
applyTranslations();

const snowContainer = document.getElementById("snow-container");

function makeSnow() {
    if (!snowEnabled) return;
    const snow = document.createElement("div");
    snow.className = "snow";
    // Крупные шестилучевые снежинки вместо точек и декоративных символов тем.
    const size = Math.random() * 13 + 16;
    snow.textContent = "❄";
    snow.style.left = Math.random() * 100 + "vw";
    snow.style.fontSize = size + "px";
    snow.style.opacity = (Math.random() * 0.28 + 0.66).toFixed(2);
    snow.style.animationDuration = (Math.random() * 10 + 19) + "s";
    snow.style.setProperty("--drift", (Math.random() * 180 - 90) + "px");
    snow.style.transform = `rotate(${Math.random() * 360}deg)`;
    snowContainer.appendChild(snow);
    setTimeout(() => snow.remove(), 30000);
}

setInterval(() => {
    if (snowEnabled && snowContainer.childElementCount < 68) makeSnow();
}, 300);
for (let i = 0; i < 34; i++) makeSnow();

document.querySelectorAll(".buttons .calc-btn").forEach(button => {
    const cap = document.createElement("span");
    cap.className = "snow-cap";
    button.appendChild(cap);
    button.dataset.snow = "1";
});

let groundSnow = 0;
let activeFlakes = 0;
let isPoweredOn = true;

function pulseDisplay() {
    const valEl = document.getElementById("display-value");
    if (!valEl) return;
    valEl.classList.remove("pulse-pop");
    void valEl.offsetWidth;
    valEl.classList.add("pulse-pop");
    setTimeout(() => valEl.classList.remove("pulse-pop"), 190);
}

function press(button, action) {
    if (!isPoweredOn || isSixtySevenPenaltyActive()) return;
    if (button) {
        button.classList.remove("is-pressed");
        void button.offsetWidth;
        button.classList.add("is-pressed");
        setTimeout(() => button.classList.remove("is-pressed"), 140);
    }

    const cap = button ? button.querySelector(".snow-cap") : null;
    const amount = button ? Number(button.dataset.snow || 0) : 0;

    if (snowEnabled && amount > 0 && button) {
        const rect = button.getBoundingClientRect();
        const count = Math.min(38, Math.max(0, 180 - activeFlakes));
        for (let i = 0; i < count; i++) {
            activeFlakes++;
            const flake = document.createElement("div");
            flake.className = "flying-snow";
            const size = Math.random() * 6 + 3.5;
            const fall = Math.max(80, window.innerHeight - rect.top - 40);
            flake.style.width = size + "px";
            flake.style.height = size + "px";
            flake.style.left = (rect.left + Math.random() * rect.width) + "px";
            flake.style.top = (rect.top + Math.random() * 10) + "px";
            flake.style.setProperty("--drift", (Math.random() * 120 - 60) + "px");
            flake.style.setProperty("--fall", fall + "px");
            flake.style.setProperty("--duration", (3.2 + Math.random() * 2.6) + "s");
            flake.style.setProperty("--spin", (Math.random() * 360 - 180) + "deg");
            document.body.appendChild(flake);
            flake.addEventListener("animationend", () => {
                flake.remove();
                activeFlakes = Math.max(0, activeFlakes - 1);
                groundSnow = Math.min(190, groundSnow + size * 0.14);
                updateGround();
            }, { once: true });
        }
        button.dataset.snow = "0";
        if (cap) {
            cap.style.height = "0px";
            cap.style.opacity = "0";
        }
    }
    action();
    pulseDisplay();
}

function updateGround() {
    const pile = document.getElementById("snow-pile");
    pile.style.height = Math.min(54 + groundSnow * 0.4, 130) + "px";
}

let current = "0";
let previous = null;
let operator = null;
let resetScreen = false;
let guestSixtySevenState = { attempts: 0, bannedUntil: 0, accountBanned: false };
let sixtySevenModalMode = "";
let sixtySevenAccountNotice = false;
let sixtySevenCountdownInterval = null;

function readSixtySevenPenaltyState() {
    const email = loadCurrentUserEmail();
    if (email) {
        const accounts = loadAccounts();
        const account = accounts[email];
        if (account) {
            return {
                scope: "account",
                email,
                accounts,
                attempts: Math.max(0, Number(account.sixtySevenAttempts) || 0),
                bannedUntil: Math.max(0, Number(account.sixtySevenBannedUntil) || 0),
                accountBanned: account.sixtySevenAccountBanned === true
            };
        }
    }

    try {
        const raw = localStorage.getItem(GUEST_SIXTY_SEVEN_KEY);
        const parsed = raw ? JSON.parse(raw) : null;
        if (parsed && typeof parsed === "object") {
            guestSixtySevenState = {
                attempts: Math.max(0, Math.floor(Number(parsed.attempts) || 0)),
                bannedUntil: Math.max(0, Number(parsed.bannedUntil) || 0),
                accountBanned: parsed.accountBanned === true
            };
        }
    } catch {}
    return { scope: "guest", ...guestSixtySevenState };
}

function saveSixtySevenPenaltyState(state) {
    if (state.scope === "account" && state.email) {
        const accounts = state.accounts || loadAccounts();
        const account = accounts[state.email];
        if (!account) return;
        account.sixtySevenAttempts = Math.max(0, Math.floor(Number(state.attempts) || 0));
        account.sixtySevenBannedUntil = Math.max(0, Number(state.bannedUntil) || 0);
        account.sixtySevenAccountBanned = state.accountBanned === true;
        // Для аккаунтов источник истины — SQLite API; этот путь оставлен только для совместимости.
        saveAccounts(accounts);
        return;
    }

    guestSixtySevenState = {
        attempts: Math.max(0, Math.floor(Number(state.attempts) || 0)),
        bannedUntil: Math.max(0, Number(state.bannedUntil) || 0),
        accountBanned: state.accountBanned === true
    };
    try { localStorage.setItem(GUEST_SIXTY_SEVEN_KEY, JSON.stringify(guestSixtySevenState)); } catch {}
}

function isSixtySevenPenaltyActive() {
    const state = readSixtySevenPenaltyState();
    return state.accountBanned || state.bannedUntil > Date.now();
}

function formatSixtySevenTimeLeft(milliseconds) {
    const total = Math.max(0, Math.ceil(milliseconds / 1000));
    const hours = Math.floor(total / 3600);
    const minutes = Math.floor((total % 3600) / 60);
    const seconds = total % 60;
    return [hours, minutes, seconds].map(value => String(value).padStart(2, "0")).join(":");
}

function renderSixtySevenNotice() {
    const badge = document.getElementById("sixty-seven-badge");
    const title = document.getElementById("sixty-seven-title");
    const message = document.getElementById("sixty-seven-message");
    const details = document.getElementById("sixty-seven-details");
    const button = document.getElementById("sixty-seven-action-btn");
    const card = document.getElementById("sixty-seven-card");
    if (!badge || !title || !message || !details || !button || !card) return;

    const en = currentLang === "en";
    card.classList.remove("penalty-warning", "penalty-temporary", "penalty-permanent");
    if (sixtySevenModalMode === "warning") {
        badge.textContent = en ? "⚠ Warning" : "⚠ Предупреждение";
        title.textContent = en ? "Do not try to get 67" : "Не пытайтесь получить 67";
        message.textContent = en
            ? "This is your first warning. Please do not deliberately make the calculator return 67."
            : "Это первое предупреждение. Пожалуйста, не пытайтесь специально получить результат 67.";
        details.textContent = en
            ? "Another attempt will result in a 24-hour calculator ban."
            : "При повторной попытке калькулятор будет заблокирован на 24 часа.";
        button.textContent = en ? "I understand" : "Понятно";
        card.classList.add("penalty-warning");
    } else if (sixtySevenModalMode === "temporary") {
        const state = readSixtySevenPenaltyState();
        const remaining = Math.max(0, state.bannedUntil - Date.now());
        badge.textContent = en ? "⛔ Temporary ban" : "⛔ Временный бан";
        title.textContent = en ? "Calculator temporarily blocked" : "Калькулятор временно заблокирован";
        message.textContent = en
            ? "You repeated the attempt to get 67. Access to the calculator is suspended."
            : "Вы повторили попытку получить 67. Доступ к калькулятору временно ограничен.";
        details.textContent = (en ? "Time remaining: " : "До разблокировки: ") + formatSixtySevenTimeLeft(remaining);
        button.textContent = en ? "Got it" : "Понятно";
        card.classList.add("penalty-temporary");
    } else if (sixtySevenModalMode === "account" && sixtySevenAccountNotice) {
        badge.textContent = en ? "🚫 Account banned" : "🚫 Аккаунт заблокирован";
        title.textContent = en ? "Account permanently blocked" : "Аккаунт заблокирован навсегда";
        message.textContent = en
            ? "You repeated the prohibited attempt after the temporary ban. This account can no longer sign in."
            : "Вы повторили запрещённую попытку после временного бана. Этот аккаунт больше не сможет войти.";
        details.textContent = en
            ? "The permanent block is saved to your account on the server. You can open your profile to view it."
            : "Постоянная блокировка сохранена на сервере в данных аккаунта. Её статус виден в профиле.";
        button.textContent = en ? "Open profile" : "Открыть профиль";
        card.classList.add("penalty-permanent");
    } else if (sixtySevenModalMode === "account") {
        badge.textContent = en ? "🚫 Access blocked" : "🚫 Доступ заблокирован";
        title.textContent = en ? "Calculator access blocked" : "Доступ к калькулятору заблокирован";
        message.textContent = en
            ? "You repeated the prohibited attempt after the temporary ban. Calculator access is blocked in this browser."
            : "Вы повторили запрещённую попытку после временного бана. Доступ к калькулятору заблокирован в этом браузере.";
        details.textContent = en ? "This restriction is stored locally in this browser." : "Это ограничение сохранено локально в этом браузере.";
        button.textContent = en ? "Got it" : "Понятно";
        card.classList.add("penalty-permanent");
    }
}

function showSixtySevenNotice(mode, accountScoped = Boolean(loadCurrentUserEmail())) {
    sixtySevenModalMode = mode;
    sixtySevenAccountNotice = mode === "account" && accountScoped;
    renderSixtySevenNotice();
    const modal = document.getElementById("sixty-seven-modal");
    if (modal) modal.classList.remove("hidden");
    if (sixtySevenCountdownInterval !== null) {
        clearInterval(sixtySevenCountdownInterval);
        sixtySevenCountdownInterval = null;
    }
    if (mode === "temporary") {
        sixtySevenCountdownInterval = setInterval(() => {
            const state = readSixtySevenPenaltyState();
            if (state.bannedUntil <= Date.now()) {
                clearInterval(sixtySevenCountdownInterval);
                sixtySevenCountdownInterval = null;
                hideSixtySevenNotice();
                return;
            }
            renderSixtySevenNotice();
        }, 1000);
    }
}

function hideSixtySevenNotice() {
    const modal = document.getElementById("sixty-seven-modal");
    if (modal) modal.classList.add("hidden");
    if (sixtySevenCountdownInterval !== null) {
        clearInterval(sixtySevenCountdownInterval);
        sixtySevenCountdownInterval = null;
    }
    sixtySevenModalMode = "";
}

function handleSixtySevenNoticeAction() {
    const wasPermanentAccountBan = sixtySevenModalMode === "account" && Boolean(loadCurrentUserEmail());
    hideSixtySevenNotice();
    if (wasPermanentAccountBan) navigateTo("profile", "up");
}

function enforceCurrentSixtySevenPenalty() {
    const state = readSixtySevenPenaltyState();
    if (state.accountBanned) showSixtySevenNotice("account", state.scope === "account");
    else if (state.bannedUntil > Date.now()) showSixtySevenNotice("temporary", state.scope === "account");
}

function registerSixtySevenAttempt() {
    const currentEmail = loadCurrentUserEmail();
    if (currentEmail) {
        const response = apiRequestSync("POST", "/api/penalty/attempt", {});
        if (response.ok && response.data.account) {
            memoryAccounts[currentEmail] = response.data.account;
            accountsLoadedFromServer = true;
            renderProfileUI();
            const outcome = response.data.outcome;
            if (outcome === "warning") showSixtySevenNotice("warning");
            else if (outcome === "temporary") showSixtySevenNotice("temporary", true);
            else showSixtySevenNotice("account", true);
            return;
        }
    }

    // Гостевые попытки сохраняются локально, так как у гостя нет серверного аккаунта.
    const state = readSixtySevenPenaltyState();
    if (state.accountBanned) {
        showSixtySevenNotice("account", state.scope === "account");
        return;
    }
    if (state.bannedUntil > Date.now()) {
        showSixtySevenNotice("temporary", state.scope === "account");
        return;
    }

    state.attempts += 1;
    if (state.attempts === 1) {
        saveSixtySevenPenaltyState(state);
        showSixtySevenNotice("warning");
    } else if (state.attempts === 2) {
        state.bannedUntil = Date.now() + SIXTY_SEVEN_BAN_MS;
        saveSixtySevenPenaltyState(state);
        showSixtySevenNotice("temporary");
    } else {
        state.accountBanned = true;
        saveSixtySevenPenaltyState(state);
        showSixtySevenNotice("account", state.scope === "account");
    }
}

// Run only after the penalty state variables above have been initialized.
enforceCurrentSixtySevenPenalty();

const displayEl = document.getElementById("display-value");
const calcPageEl = document.getElementById("page-calculator");

function update() {
    displayEl.textContent = current;
    displayEl.classList.toggle("is-error", current === "Ошибка" || current === "Error");
}

function setButtonsDisabled(disabled) {
    document.querySelectorAll(".buttons .calc-btn").forEach(btn => {
        btn.disabled = disabled;
    });
}

function togglePower() {
    isPoweredOn = !isPoweredOn;
    clearAll();
    calcPageEl.classList.toggle("is-off", !isPoweredOn);
    setButtonsDisabled(!isPoweredOn);
}

function number(value) {
    if (!isPoweredOn || isSixtySevenPenaltyActive()) return;
    if (current === "Ошибка" || current === "Error" || resetScreen) {
        current = value === "." ? "0." : value;
        resetScreen = false;
    } else if (value === ".") {
        if (!current.includes(".")) current += ".";
    } else {
        current = current === "0" ? value : current + value;
    }
    update();
}

function operation(op) {
    if (!isPoweredOn || isSixtySevenPenaltyActive() || current === "Ошибка" || current === "Error") return;
    if (operator !== null && !resetScreen) {
        calculate();
        if (current === "Ошибка" || current === "Error") return;
    }
    const parsed = parseFloat(current);
    if (!Number.isFinite(parsed)) return;
    previous = parsed;
    operator = op;
    resetScreen = true;
}

function setErrorState() {
    current = currentLang === "en" ? "Error" : "Ошибка";
    previous = null;
    operator = null;
    resetScreen = true;
    update();
}

function calculate() {
    if (!isPoweredOn || isSixtySevenPenaltyActive() || current === "Ошибка" || current === "Error" || operator === null || previous === null) return;
    const a = previous;
    const b = parseFloat(current);
    if (!Number.isFinite(a) || !Number.isFinite(b)) {
        setErrorState();
        return;
    }

    let result;
    switch (operator) {
        case "+": result = a + b; break;
        case "-": result = a - b; break;
        case "*": result = a * b; break;
        case "/":
            if (b === 0) {
                setErrorState();
                return;
            }
            result = a / b;
            break;
        default:
            return;
    }

    if (!Number.isFinite(result)) setErrorState();
    else current = String(Number(result.toPrecision(10)));
    previous = null;
    operator = null;
    resetScreen = true;
    update();
    if (Number.isFinite(result) && Number(current) === 67) {
        registerSixtySevenAttempt();
    }
}

function clearAll() {
    current = "0";
    previous = null;
    operator = null;
    resetScreen = false;
    update();
}

function deleteLast() {
    if (!isPoweredOn || current === "Ошибка" || current === "Error") {
        clearAll();
        return;
    }
    if (resetScreen) return;
    current = current.length > 1 ? current.slice(0, -1) : "0";
    if (current === "-" || current === "") current = "0";
    update();
}

document.addEventListener("keydown", event => {
    const sixtySevenModal = document.getElementById("sixty-seven-modal");
    if (sixtySevenModal && !sixtySevenModal.classList.contains("hidden")) {
        if (event.key === "Escape" || event.key === "Enter") {
            event.preventDefault();
            if (event.key === "Enter") handleSixtySevenNoticeAction();
        }
        return;
    }
    if (!friendProfileModal.classList.contains("hidden")) {
        if (event.key === "Escape") {
            event.preventDefault();
            closeFriendProfileModal();
        }
        return;
    }
    if (!authModal.classList.contains("hidden")) {
        if (event.key === "Escape") {
            event.preventDefault();
            closeAuthModal();
        }
        return;
    }
    if (!disclaimerModal.classList.contains("hidden")) {
        if (event.key === "Escape" || event.key === "Enter") {
            event.preventDefault();
            closeDisclaimer();
        }
        return;
    }
    if (activePage === "notes" && !notesUnlocked) {
        if (/^[0-9]$/.test(event.key)) {
            event.preventDefault();
            pressPinDigit(event.key);
        } else if (event.key === "Backspace") {
            event.preventDefault();
            backspacePinDigit();
        } else if (event.key === "Escape") {
            event.preventDefault();
            clearPinInput();
        }
        return;
    }
    if (activePage !== "calculator" || !isPoweredOn) return;
    if ("0123456789.".includes(event.key)) number(event.key);
    else if (["+", "-", "*", "/"].includes(event.key)) operation(event.key);
    else if (event.key === "Enter" || event.key === "=") calculate();
    else if (event.key === "Backspace") deleteLast();
    else if (event.key === "Escape") clearAll();
});

function syncTimerRunningClass() {
    const circle = document.getElementById("timer-circle");
    if (circle) circle.classList.toggle("is-running", timerInterval !== null);
}

function setStatusText(text) {
    setTextSafe("timer-status", text);
}

function getMinutesInput() {
    const field = document.getElementById("timer-minutes");
    const val = Math.max(1, Math.min(999, Math.floor(Number(field.value) || 5)));
    field.value = val;
    return val;
}

function renderTimer() {
    const mins = Math.floor(timerRemaining / 60);
    const secs = timerRemaining % 60;
    setTextSafe("timer-readout",
        String(mins).padStart(2, "0") + ":" + String(secs).padStart(2, "0"));
}

function setPresetMinutes(mins) {
    pauseTimer();
    document.getElementById("timer-minutes").value = mins;
    timerRemaining = mins * 60;
    renderTimer();
    setStatusText((currentLang === "en" ? "Selected: " : "Выбрано: ") + mins + " " + t("preset_min"));
}

const timerMinutesInput = document.getElementById("timer-minutes");
if (timerMinutesInput) {
    timerMinutesInput.addEventListener("change", () => {
        if (timerInterval === null) {
            const mins = getMinutesInput();
            timerRemaining = mins * 60;
            renderTimer();
            setStatusText(t("timer_ready"));
        }
    });
}

function startTimer() {
    if (timerInterval !== null) return;
    if (timerRemaining <= 0) {
        timerRemaining = getMinutesInput() * 60;
        renderTimer();
    }
    setStatusText(t("timer_running"));
    timerInterval = setInterval(() => {
        if (timerRemaining > 1) {
            timerRemaining--;
            renderTimer();
        } else {
            timerRemaining = 0;
            renderTimer();
            pauseTimer();
            setStatusText(snowEnabled ? t("timer_done_snow") : t("timer_done"));
        }
    }, 1000);
    syncTimerRunningClass();
}

function pauseTimer() {
    if (timerInterval !== null) {
        clearInterval(timerInterval);
        timerInterval = null;
        syncTimerRunningClass();
        if (timerRemaining > 0) setStatusText(t("timer_paused"));
    }
}

function resetTimer() {
    pauseTimer();
    timerRemaining = getMinutesInput() * 60;
    renderTimer();
    setStatusText(t("timer_reset"));
}

// Единая короткая анимация нажатия для каждой кнопки на странице.
(function enableUniversalButtonTapAnimation() {
    function animateButton(button) {
        if (!button || button.disabled) return;
        button.classList.remove("button-tapped");
        void button.offsetWidth;
        button.classList.add("button-tapped");
        window.setTimeout(() => button.classList.remove("button-tapped"), 820);
    }
    document.addEventListener("pointerdown", event => {
        const button = event.target.closest("button");
        if (button) animateButton(button);
    }, true);
    // Поддержка клавиатуры и программного click без pointerdown.
    document.addEventListener("click", event => {
        if (event.detail === 0) {
            const button = event.target.closest("button");
            if (button) animateButton(button);
        }
    }, true);
})();
document.addEventListener("DOMContentLoaded", () => renderNotifications());
</script>

</body>
</html>
"""


@app.route("/")
def home():
    return HTML_PAGE


if __name__ == "__main__":
    app.run(debug=True)
