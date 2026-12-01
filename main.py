from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timedelta
from contextlib import contextmanager
from pathlib import Path
import sqlite3
import shutil
import secrets
import hashlib
import hmac
import time
import re

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DB_PATH = BASE_DIR / "data.db"


app = FastAPI(title="범용 링크 연동형 예약 모니터링 플랫폼")


# ─────────────────────────────────────────────
# 데이터베이스 (SQLite) — 서버를 껐다 켜도 데이터가 유지됩니다.
# ─────────────────────────────────────────────
@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def drop_column_if_exists(conn, table: str, column: str):
    # 예전 버전에서 만든 data.db 에 남아 있는, 더 이상 쓰지 않는 칸을 정리합니다.
    columns = [row["name"] for row in conn.execute(f"PRAGMA table_info({table})")]
    if column in columns:
        # 칸을 지우기 전에 원래 data.db 를 _backup 폴더에 한 번 복사해 둡니다.
        backup = BASE_DIR / "_backup" / "data_before_update.db"
        if not backup.exists():
            backup.parent.mkdir(exist_ok=True)
            shutil.copy2(DB_PATH, backup)
        conn.execute(f"ALTER TABLE {table} DROP COLUMN {column}")


def init_db():
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                username      TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                name          TEXT NOT NULL,
                created_at    TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token      TEXT PRIMARY KEY,
                username   TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS conditions (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id        TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                title          TEXT NOT NULL,
                date           TEXT NOT NULL,
                time_range     TEXT NOT NULL,
                target_url     TEXT NOT NULL,
                check_interval INTEGER NOT NULL,
                created_at     TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notifications (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id      TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                title        TEXT NOT NULL,
                date         TEXT NOT NULL,
                time_range   TEXT NOT NULL,
                matched_slot TEXT NOT NULL,
                target_url   TEXT NOT NULL,
                message      TEXT NOT NULL,
                timestamp    TEXT NOT NULL
            );
            """
        )
        drop_column_if_exists(conn, "users", "phone")
        drop_column_if_exists(conn, "conditions", "extra_option")
        drop_column_if_exists(conn, "conditions", "service_type")
        drop_column_if_exists(conn, "notifications", "service_type")


init_db()


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


# ─────────────────────────────────────────────
# 비밀번호 해시 (평문 저장 X)
# ─────────────────────────────────────────────
PBKDF2_ITERATIONS = 200_000


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITERATIONS).hex()
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iterations, salt, digest = stored.split("$")
        check = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations)).hex()
        return hmac.compare_digest(check, digest)
    except ValueError:
        return False


def validate_password_rule(password: str, label: str = "비밀번호"):
    if len(password) < 6 or not re.search(r"[a-zA-Z]", password) or not re.search(r"[0-9]", password):
        raise HTTPException(status_code=400, detail=f"{label}는 영문과 숫자를 섞어 6자 이상이어야 합니다.")


# ─────────────────────────────────────────────
# 로그인 인증 — 로그인하면 토큰을 발급하고,
# 이후 요청은 "Authorization: Bearer <토큰>" 헤더로 본인 확인을 합니다.
# 토큰은 발급 후 7일이 지나면 만료됩니다.
# ─────────────────────────────────────────────
SESSION_DAYS = 7


def session_cutoff() -> str:
    return (datetime.now() - timedelta(days=SESSION_DAYS)).strftime("%Y-%m-%d %H:%M:%S")


def get_current_user(authorization: Optional[str] = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="로그인이 필요합니다.")
    token = authorization.removeprefix("Bearer ").strip()
    with get_db() as conn:
        row = conn.execute("SELECT username, created_at FROM sessions WHERE token = ?", (token,)).fetchone()
        if row and row["created_at"] < session_cutoff():
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            row = None
    if not row:
        raise HTTPException(status_code=401, detail="로그인 정보가 만료되었습니다. 다시 로그인해주세요.")
    return row["username"]


# ─────────────────────────────────────────────
# 로그인 시도 제한 — 같은 아이디로 1분 안에 5번 틀리면 잠시 막습니다.
# (비밀번호를 무작위로 넣어보는 공격을 어렵게 합니다.)
# ─────────────────────────────────────────────
LOGIN_FAIL_LIMIT = 5
LOGIN_FAIL_WINDOW = 60  # 초
login_failures: dict[str, list[float]] = {}


def recent_failures(key: str) -> list[float]:
    cutoff = time.time() - LOGIN_FAIL_WINDOW
    for name in list(login_failures):
        login_failures[name] = [t for t in login_failures[name] if t > cutoff]
        if not login_failures[name]:
            del login_failures[name]
    return login_failures.get(key, [])


# ─────────────────────────────────────────────
# 요청 데이터 모델
# ─────────────────────────────────────────────
class UserSignup(BaseModel):
    username: str
    password: str
    name: str


class UserLogin(BaseModel):
    username: str
    password: str


class PasswordChange(BaseModel):
    old_password: str
    new_password: str


class ReservationCondition(BaseModel):
    title: str
    date: str
    time_range: str
    target_url: str
    check_interval: Optional[int] = 3000


class SlotToggle(BaseModel):
    url: Optional[str] = None
    time: str
    status: str


class SiteReset(BaseModel):
    url: Optional[str] = None


ALLOWED_INTERVALS = {1000, 3000, 5000, 10000}


# ─────────────────────────────────────────────
# 시간 처리 — "24:00"(하루의 끝)도 올바르게 처리하기 위해 분 단위 숫자로 비교합니다.
# ─────────────────────────────────────────────
def to_minutes(hhmm: str) -> int:
    match = re.fullmatch(r"(\d{1,2}):(\d{2})", hhmm.strip())
    if not match:
        raise ValueError(f"잘못된 시간 형식: {hhmm}")
    hour, minute = int(match.group(1)), int(match.group(2))
    if hour == 24 and minute == 0:
        return 24 * 60
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"잘못된 시간: {hhmm}")
    return hour * 60 + minute


def parse_time_range(time_range: str) -> tuple[int, int]:
    if "~" not in time_range:
        raise ValueError("시간 범위는 '시작~종료' 형식이어야 합니다.")
    start_str, end_str = time_range.split("~", 1)
    start, end = to_minutes(start_str), to_minutes(end_str)
    if start >= end:
        raise ValueError("종료 시간은 시작 시간보다 늦어야 합니다.")
    return start, end


def is_http_url(url: str) -> bool:
    return bool(re.match(r"^https?://[^\s]+$", url))


# ─────────────────────────────────────────────
# 페이지
# ─────────────────────────────────────────────
@app.get("/")
def read_root():
    return RedirectResponse(url="/ui/")


# ─────────────────────────────────────────────
# 회원 기능
# ─────────────────────────────────────────────
@app.post("/auth/signup")
def signup(user: UserSignup):
    username = user.username.strip()
    password = user.password.strip()
    name = user.name.strip()

    if not name or len(name) > 20:
        raise HTTPException(status_code=400, detail="이름은 1~20자로 입력해주세요.")
    if not re.fullmatch(r"[A-Za-z0-9_]{4,20}", username):
        raise HTTPException(status_code=400, detail="아이디는 영문, 숫자, 밑줄(_)로 4~20자여야 합니다.")
    validate_password_rule(password)

    with get_db() as conn:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise HTTPException(status_code=400, detail="이미 사용 중인 아이디입니다.")
        conn.execute(
            "INSERT INTO users (username, password_hash, name, created_at) VALUES (?, ?, ?, ?)",
            (username, hash_password(password), name, now_str()),
        )
    return {"message": f"{name}님, 가입이 완료되었습니다. 로그인해주세요.", "username": username}


@app.post("/auth/login")
def login(user: UserLogin):
    username = user.username.strip()
    password = user.password.strip()

    fail_key = username[:50]
    if len(recent_failures(fail_key)) >= LOGIN_FAIL_LIMIT:
        raise HTTPException(status_code=429, detail="로그인 시도가 너무 많습니다. 1분 뒤에 다시 시도해주세요.")

    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        # 아이디/비밀번호 중 무엇이 틀렸는지 알려주지 않는 것이 보안상 안전합니다.
        if not row or not verify_password(password, row["password_hash"]):
            login_failures.setdefault(fail_key, []).append(time.time())
            raise HTTPException(status_code=400, detail="아이디 또는 비밀번호가 올바르지 않습니다.")
        login_failures.pop(fail_key, None)
        # 만료된 예전 로그인 기록을 이때 함께 정리합니다.
        conn.execute("DELETE FROM sessions WHERE created_at < ?", (session_cutoff(),))
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions (token, username, created_at) VALUES (?, ?, ?)",
            (token, username, now_str()),
        )

    return {
        "message": "로그인 성공!",
        "token": token,
        "username": username,
        "name": row["name"],
    }


@app.get("/auth/me")
def get_me(username: str = Depends(get_current_user)):
    with get_db() as conn:
        row = conn.execute("SELECT username, name FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row)


@app.post("/auth/logout")
def logout(authorization: Optional[str] = Header(default=None), username: str = Depends(get_current_user)):
    token = authorization.removeprefix("Bearer ").strip()
    with get_db() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
    return {"message": "로그아웃되었습니다."}


@app.post("/auth/change-password")
def change_password(
    data: PasswordChange,
    authorization: Optional[str] = Header(default=None),
    username: str = Depends(get_current_user),
):
    token = authorization.removeprefix("Bearer ").strip()
    with get_db() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
        if not verify_password(data.old_password.strip(), row["password_hash"]):
            raise HTTPException(status_code=400, detail="현재 비밀번호가 올바르지 않습니다.")
        new_password = data.new_password.strip()
        validate_password_rule(new_password, "새 비밀번호")
        conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (hash_password(new_password), username))
        # 비밀번호를 바꾸면 다른 기기에 남아 있던 로그인은 모두 끊습니다.
        conn.execute("DELETE FROM sessions WHERE username = ? AND token != ?", (username, token))
    return {"message": "비밀번호를 변경했습니다."}


@app.delete("/auth/withdraw")
def withdraw_membership(username: str = Depends(get_current_user)):
    with get_db() as conn:
        # ON DELETE CASCADE 로 세션·감시 조건·알림 기록이 함께 삭제됩니다.
        conn.execute("DELETE FROM users WHERE username = ?", (username,))
    return {"message": "탈퇴가 완료되었습니다. 감시 조건과 알림 기록도 모두 삭제했습니다."}


# ─────────────────────────────────────────────
# 가상 예약 사이트 (시뮬레이터)
#   - 실제 예약 사이트 대신, 링크(URL)마다 00:00~23:00 슬롯 상태를 메모리에 보관합니다.
#   - 한 번도 건드리지 않은 링크는 저장하지 않고 "전부 매진"으로 취급합니다.
# ─────────────────────────────────────────────
dynamic_target_sites: dict[str, dict[str, str]] = {}
DEFAULT_TARGET_URL = "http://127.0.0.1:8000/target-site"


def all_booked() -> dict[str, str]:
    return {f"{h:02d}:00": "BOOKED" for h in range(24)}


def get_slots(url: str) -> dict[str, str]:
    return dynamic_target_sites.get(url) or all_booked()


@app.get("/target/status")
def get_target_status(url: str = DEFAULT_TARGET_URL):
    return {"url": url, "slots": get_slots(url)}


@app.post("/target/toggle-slot")
def toggle_slot_status(data: SlotToggle):
    url = (data.url or DEFAULT_TARGET_URL).strip()

    if not is_http_url(url):
        raise HTTPException(status_code=400, detail="링크는 http:// 또는 https:// 로 시작해야 합니다.")
    if data.status not in ("AVAILABLE", "BOOKED"):
        raise HTTPException(status_code=400, detail="status 는 AVAILABLE 또는 BOOKED 여야 합니다.")

    slots = dynamic_target_sites.setdefault(url, all_booked())
    if data.time not in slots:
        raise HTTPException(status_code=400, detail="존재하지 않는 시간대입니다.")
    slots[data.time] = data.status
    return {"message": f"[{url}] {data.time} 상태가 {data.status}로 변경됨", "slots": slots}


@app.post("/target/reset")
def reset_target_site(data: SiteReset):
    url = (data.url or DEFAULT_TARGET_URL).strip()
    dynamic_target_sites.pop(url, None)
    return {"message": "모든 시간대를 매진으로 되돌렸습니다.", "slots": all_booked()}


# ─────────────────────────────────────────────
# 감시 조건
# ─────────────────────────────────────────────
# 이미 알려준 빈자리 — 조건 id 마다 "알림을 보낸 시간대"를 기억해 둡니다.
# 감시를 다시 시작했을 때 같은 빈자리를 또 알리지 않기 위한 것입니다.
notified_slots: dict[int, set[str]] = {}


def get_own_condition(conn, condition_id: int, username: str):
    row = conn.execute("SELECT * FROM conditions WHERE id = ?", (condition_id,)).fetchone()
    # 남의 조건이어도 "없음"으로 응답해서 존재 여부를 노출하지 않습니다.
    if not row or row["user_id"] != username:
        raise HTTPException(status_code=404, detail="해당 감시 조건을 찾을 수 없습니다.")
    return row


MAX_CONDITIONS = 20


def clean_condition(condition: ReservationCondition) -> tuple:
    # 등록과 수정이 같은 규칙을 쓰도록 입력값 검사를 한곳에 모았습니다.
    title = condition.title.strip()
    target_url = condition.target_url.strip()

    if not title or len(title) > 60:
        raise HTTPException(status_code=400, detail="예약 이름은 1~60자로 입력해주세요.")
    if not is_http_url(target_url):
        raise HTTPException(status_code=400, detail="링크는 http:// 또는 https:// 로 시작해야 합니다.")
    try:
        datetime.strptime(condition.date, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(status_code=400, detail="날짜 형식이 올바르지 않습니다.")
    if condition.date < today_str():
        raise HTTPException(status_code=400, detail="지난 날짜는 선택할 수 없습니다.")
    try:
        parse_time_range(condition.time_range)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    interval = condition.check_interval if condition.check_interval in ALLOWED_INTERVALS else 3000
    return title, condition.date, condition.time_range, target_url, interval


@app.post("/conditions", status_code=201)
def create_condition(condition: ReservationCondition, username: str = Depends(get_current_user)):
    values = clean_condition(condition)

    with get_db() as conn:
        count = conn.execute("SELECT COUNT(*) FROM conditions WHERE user_id = ?", (username,)).fetchone()[0]
        if count >= MAX_CONDITIONS:
            raise HTTPException(status_code=400, detail=f"감시는 최대 {MAX_CONDITIONS}건까지 등록할 수 있습니다.")
        cur = conn.execute(
            """INSERT INTO conditions
               (user_id, title, date, time_range, target_url, check_interval, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (username, *values, now_str()),
        )
        cond_id = cur.lastrowid
        row = conn.execute("SELECT * FROM conditions WHERE id = ?", (cond_id,)).fetchone()
    return {"message": "등록 성공", "condition_id": cond_id, "data": dict(row)}


@app.put("/conditions/{condition_id}")
def update_condition(condition_id: int, condition: ReservationCondition, username: str = Depends(get_current_user)):
    values = clean_condition(condition)

    with get_db() as conn:
        get_own_condition(conn, condition_id, username)
        conn.execute(
            """UPDATE conditions
               SET title = ?, date = ?, time_range = ?, target_url = ?, check_interval = ?
               WHERE id = ?""",
            (*values, condition_id),
        )
        row = conn.execute("SELECT * FROM conditions WHERE id = ?", (condition_id,)).fetchone()
    notified_slots.pop(condition_id, None)
    return {"message": "수정 성공", "condition_id": condition_id, "data": dict(row)}


@app.post("/conditions/cleanup")
def delete_expired_conditions(username: str = Depends(get_current_user)):
    with get_db() as conn:
        cur = conn.execute("DELETE FROM conditions WHERE user_id = ? AND date < ?", (username, today_str()))
        deleted = cur.rowcount
    return {"message": f"지난 예약 {deleted}건을 정리했습니다.", "deleted": deleted}


@app.get("/conditions")
def get_my_conditions(username: str = Depends(get_current_user)):
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM conditions WHERE user_id = ? ORDER BY date, time_range, id", (username,)).fetchall()
    conditions = [dict(row) for row in rows]
    return {"total": len(conditions), "conditions": conditions}


@app.delete("/conditions/{condition_id}")
def delete_condition(condition_id: int, username: str = Depends(get_current_user)):
    with get_db() as conn:
        get_own_condition(conn, condition_id, username)
        conn.execute("DELETE FROM conditions WHERE id = ?", (condition_id,))
    notified_slots.pop(condition_id, None)
    return {"message": "삭제 성공"}


@app.post("/conditions/{condition_id}/check")
def check_seat_availability(condition_id: int, username: str = Depends(get_current_user)):
    with get_db() as conn:
        condition = dict(get_own_condition(conn, condition_id, username))

    if condition["date"] < today_str():
        return {"status": "EXPIRED", "message": "날짜가 지나 감시를 멈췄습니다."}

    target_url = condition["target_url"]
    start, end = parse_time_range(condition["time_range"])

    # 희망 시간 범위 [시작, 종료] 안의 빈자리를 이른 시간부터 모두 찾습니다.
    available_slots = [
        slot_time
        for slot_time, status in sorted(get_slots(target_url).items())
        if status == "AVAILABLE" and start <= to_minutes(slot_time) <= end
    ]

    if not available_slots:
        notified_slots.pop(condition_id, None)
        return {
            "status": "WAITING",
            "message": f"희망 시간대({condition['time_range']})에 아직 빈자리가 없습니다.",
        }

    # 이미 알려준 빈자리는 건너뜁니다. 그 자리가 다시 매진됐다가 또 나오면 새 빈자리로 봅니다.
    already = notified_slots.get(condition_id, set()) & set(available_slots)
    new_slots = [slot for slot in available_slots if slot not in already]
    if not new_slots:
        notified_slots[condition_id] = already
        return {
            "status": "WAITING",
            "message": f"새로 나온 빈자리가 없습니다. ({', '.join(sorted(already))}은 이미 알려드렸습니다.)",
        }
    notified_slots[condition_id] = set(available_slots)

    # 가장 이른 새 빈자리를 대표로 알리고, 나머지는 함께 보여줄 수 있게 목록으로 돌려줍니다.
    matched_slot = new_slots[0]

    message = f"{condition['title']} {condition['date']} {matched_slot} 빈자리를 찾았습니다."
    with get_db() as conn:
        # 같은 빈자리를 다시 찾으면 기록을 새로 쌓지 않고 발견 시각만 갱신합니다.
        same = conn.execute(
            """SELECT id FROM notifications
               WHERE user_id = ? AND title = ? AND date = ? AND matched_slot = ? AND target_url = ?""",
            (username, condition["title"], condition["date"], matched_slot, target_url),
        ).fetchone()
        if same:
            notif_id = same["id"]
            conn.execute("UPDATE notifications SET timestamp = ? WHERE id = ?", (now_str(), notif_id))
        else:
            cur = conn.execute(
                """INSERT INTO notifications
                   (user_id, title, date, time_range, matched_slot, target_url, message, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (username, condition["title"], condition["date"],
                 condition["time_range"], matched_slot, target_url, message, now_str()),
            )
            notif_id = cur.lastrowid

    return {
        "status": "SUCCESS",
        "message": message,
        "notification_id": notif_id,
        "matched_slot": matched_slot,
        "available_slots": available_slots,
        "target_url": target_url,
    }


# ─────────────────────────────────────────────
# 알림 기록
# ─────────────────────────────────────────────
@app.get("/notifications")
def get_notifications(username: str = Depends(get_current_user)):
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM notifications WHERE user_id = ? ORDER BY timestamp DESC, id DESC", (username,)
        ).fetchall()
    notifications = [dict(row) for row in rows]
    return {"total": len(notifications), "notifications": notifications}


@app.delete("/notifications")
def clear_notifications(username: str = Depends(get_current_user)):
    with get_db() as conn:
        conn.execute("DELETE FROM notifications WHERE user_id = ?", (username,))
    return {"message": "알림 기록을 모두 삭제했습니다."}


# ─────────────────────────────────────────────
# 정적 페이지
# ─────────────────────────────────────────────
@app.get("/target-site")
def serve_target_site():
    return FileResponse(STATIC_DIR / "target_site.html")


app.mount("/ui", StaticFiles(directory=STATIC_DIR, html=True), name="static")
