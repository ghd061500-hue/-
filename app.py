"""세이프체크 (SafeCheck) — 유료 판독 서버.

구조 요약
- 무료 맛보기 1회: 위험도/점수 + 2줄 요약만 공개 (HMAC 서명 쿠키로 1회 제한)
- 유료 열람: 1회 정밀 리포트 — 첫 구매 특가 1,000원, 이후 1,900원 / 6,900원 30일 무제한 패스
  (첫 구매 여부는 서명 쿠키 sc_used_welcome + 주문 DB의 동일 번호 결제 이력으로 서버가 판정한다)
- 결제: 페이앱(PayApp) REST API v2 — payrequest로 결제창을 만들고, feedbackurl 웹노티로
  승인 결과를 주문 기록에 반영한다. 결제창 복귀 후에는 status API로 이용권을 발급한다.
- 저장소: `DATABASE_URL`이 있으면 PostgreSQL(Neon) 영구 DB, 없으면 SQLite 파일. 두 백엔드를
  같은 코드로 쓰도록 `db.py`가 문법·드라이버 차이를 흡수한다(앱 코드는 sqlite3 스타일 그대로).
- 패스는 HMAC 서명 토큰(쿠키 + X-Pass-Token)으로 발급되어 Render가 재시작해도 유지된다.
- 입력은 사진(base64)뿐 아니라 PDF 파일도 받는다. PDF는 텍스트를 추출하고 앞 몇 페이지를
  그림으로 렌더링해 Vision 모델에 함께 넘긴다(스캔 PDF·표·등기부등본 레이아웃 대응).
- 신고 도우미: 판독 결과를 경찰청·KISA·금감원 양식에 붙여넣을 신고서 초안으로 만들고
  공식 사이트 바로가기를 함께 준다(scam_reports.build_report_guide).
- 사기 제보 DB: 추출된 의심 번호·도메인·계좌를 제보 테이블(scam_reports)에 누적해, 판독할 때
  제보 이력이 있으면 response의 community_reports로 경고 배지를 내려 준다. 원문은 저장하지 않는다.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote

import requests
from flask import Flask, jsonify, make_response, redirect, request, send_from_directory

import db
import scam_reports

try:  # PyMuPDF 1.24+ 모듈명은 pymupdf, 예전 이름은 fitz 다.
    import pymupdf as fitz
    _FITZ_ERR = None
except ImportError:  # pragma: no cover - 설치 실패해도 사진 판독은 계속 동작해야 한다
    try:
        import fitz  # type: ignore

        _FITZ_ERR = None
    except ImportError:
        fitz = None
        _FITZ_ERR = "PDF 판독 모듈(PyMuPDF)을 불러오지 못했습니다."

app = Flask(__name__, static_folder="public")
# 사진은 클라이언트에서 1400px JPEG로 줄여 보내지만, PDF는 원본을 base64로 감싸 보내므로
# 15MB PDF(≈20MB base64) + 여유분까지 받도록 늘린다. 실제 파일 크기 제한은 PDF_MAX_BYTES에서 따로 검사한다.
app.config["MAX_CONTENT_LENGTH"] = 26 * 1024 * 1024  # 26MB

DEFAULT_SIGNING_SEED = "safecheck-local-dev-signing-seed"

PASS_COOKIE = "sc_pass"
TRIAL_COOKIE = "sc_trial"
TRIAL_TTL = 60 * 60 * 24 * 365  # 무료 맛보기 기록 보존 1년
PASS_HEADER = "X-Pass-Token"

# 제보(사기 DB) 어뷰징 방지용 이용자 식별 쿠키. 값은 임의 문자열이고, DB에는 해시만 남긴다.
REPORT_SESSION_COOKIE = "sc_rid"
REPORT_SESSION_TTL = 60 * 60 * 24 * 365

# 첫 구매 특가 소진 표시(서명 쿠키). 쿠키를 지워도 주문 DB의 같은 번호 결제 이력이 남아
# 서버가 다시 1,000원을 주지 않는다.
WELCOME_COOKIE = "sc_used_welcome"
WELCOME_TTL = 60 * 60 * 24 * 365  # 특가 소진 기록 보존 1년

WELCOME_PRICE = 1000  # 첫 구매 특가(페이앱 최소 결제 금액)
SINGLE_PRICE = 1900  # 첫 구매 이후 1회 정밀 리포트 정가
PASS30_PRICE = 6900  # 30일 무제한 패스

PLANS = {
    "single": {
        "plan": "single",
        "name": "1회 정밀 판독 리포트",
        "goodname": "세이프체크 1회 정밀 판독",
        "amount": SINGLE_PRICE,
        "welcome_amount": WELCOME_PRICE,
        "amounts": (WELCOME_PRICE, SINGLE_PRICE),
        "days": 0,
        "credits": 1,
        "credit_valid_days": 30,
    },
    "pass30": {
        "plan": "pass30",
        "name": "가족 안심 패스 (30일)",
        "goodname": "세이프체크 30일 무제한 패스",
        "amount": PASS30_PRICE,
        "amounts": (PASS30_PRICE,),
        "days": 30,
        "credits": None,
    },
}

# 토스 연동 시절 발급된 토큰의 plan 값("monthly")은 같은 30일 패스로 취급한다.
PLAN_ALIASES = {"monthly": "pass30"}


def normalize_plan(plan) -> str:
    key = str(plan or "").strip().lower()
    key = PLAN_ALIASES.get(key, key)
    return key if key in PLANS else ""


# ---------------------------------------------------------------- 환경변수
PAYAPP_API_URL = "https://api.payapp.kr/oapi/v2"
KST = timezone(timedelta(hours=9))


def openai_key():
    return os.environ.get("OPENAI_API_KEY", "")


def payapp_userid() -> str:
    return os.environ.get("PAYAPP_USERID", "nakedjean").strip()


def payapp_linkkey() -> str:
    return os.environ.get("PAYAPP_LINKKEY", "").strip()


def payapp_linkval() -> str:
    return os.environ.get("PAYAPP_LINKVAL", "").strip()


def payapp_requestkey() -> str:
    return os.environ.get("PAYAPP_REQUESTKEY", "").strip()


def payapp_configured() -> bool:
    return bool(payapp_userid() and payapp_linkkey() and payapp_linkval() and payapp_requestkey())


def payapp_hash(userid: str, stamp: str) -> str:
    """페이앱 위변조 방지 해시: sha256(userid + requestdate/responsedate + requestkey)."""
    return hashlib.sha256((userid + stamp + payapp_requestkey()).encode("utf-8")).hexdigest()


def _same(a, b) -> bool:
    """문자열을 바이트로 바꿔 상수 시간 비교(비ASCII 입력에서도 예외가 나지 않게)."""
    return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


def public_base_url() -> str:
    """페이앱에 알려 줄 우리 서비스의 외부 주소(feedbackurl·returnurl의 기준)."""
    base = (os.environ.get("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    if base:
        return base
    host = (request.host or "").strip()
    scheme = "http" if host.startswith(("localhost", "127.0.0.1")) else "https"
    return f"{scheme}://{host}"


# ---------------------------------------------------------------- 서명 토큰
def signing_secret():
    """PASS_SIGNING_SECRET 우선, 없으면 TOSS_SECRET_KEY → APP_SECRET → SESSION_SECRET 순으로 대체."""
    seed = (
        os.environ.get("PASS_SIGNING_SECRET")
        or os.environ.get("TOSS_SECRET_KEY")
        or os.environ.get("APP_SECRET")
        or os.environ.get("SESSION_SECRET")
        or DEFAULT_SIGNING_SEED
    )
    return hashlib.sha256(("safecheck-token-v1:" + seed).encode("utf-8")).digest()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_token(payload: dict) -> str:
    body = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = _b64e(hmac.new(signing_secret(), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_token(token):
    if not isinstance(token, str) or token.count(".") != 1:
        return None
    body, sig = token.split(".")
    expected = _b64e(hmac.new(signing_secret(), body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(_b64d(body))
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    try:
        exp = int(payload.get("exp", 0))
    except (TypeError, ValueError):
        return None
    if exp and exp < int(time.time()):
        return None
    return payload


def pass_payload(plan: str, credits=None, order_id=None) -> dict:
    now = int(time.time())
    spec = PLANS[plan]
    if spec["days"]:
        exp = now + spec["days"] * 86400
        credit_value = None
    else:
        exp = now + spec["credit_valid_days"] * 86400
        credit_value = spec["credits"] if credits is None else int(credits)
    payload = {
        "v": 1,
        "typ": "pass",
        "plan": plan,
        "credits": credit_value,
        "iat": now,
        "exp": exp,
        "jti": secrets.token_hex(8),
    }
    if order_id:
        payload["oid"] = str(order_id)
    return payload


def trial_payload() -> dict:
    now = int(time.time())
    return {"v": 1, "typ": "trial", "iat": now, "exp": now + TRIAL_TTL, "jti": secrets.token_hex(8)}


def welcome_payload(order_id=None) -> dict:
    """첫 구매 특가 소진 표시(서명 쿠키). 이미 유료 결제를 마쳤다는 사실만 담는다."""
    now = int(time.time())
    payload = {"v": 1, "typ": "welcome", "iat": now, "exp": now + WELCOME_TTL, "jti": secrets.token_hex(8)}
    if order_id:
        payload["oid"] = str(order_id)
    return payload


def pass_status(payload):
    if not payload or payload.get("typ") != "pass":
        return {"active": False, "plan": None, "credits": None, "expiresAt": None, "daysLeft": 0}
    plan = normalize_plan(payload.get("plan")) or payload.get("plan")
    credits = payload.get("credits")
    exp = int(payload.get("exp", 0))
    days = int(PLANS.get(plan, {}).get("days") or 0)
    if days:
        active = exp > int(time.time())
    else:
        active = int(credits or 0) > 0
    return {
        "active": active,
        "plan": plan,
        "planName": PLANS.get(plan, {}).get("name"),
        "credits": credits,
        "expiresAt": exp,
        "daysLeft": max(0, (exp - int(time.time()) + 86399) // 86400),
    }


def request_pass_token():
    token = request.cookies.get(PASS_COOKIE)
    if not token:
        token = request.headers.get(PASS_HEADER)
    if not token:
        data = request.get_json(silent=True) or {}
        token = data.get("passToken")
    return token


def active_pass():
    payload = verify_token(request_pass_token())
    status = pass_status(payload)
    if not status["active"]:
        return None
    return payload


def trial_used() -> bool:
    payload = verify_token(request.cookies.get(TRIAL_COOKIE))
    return bool(payload and payload.get("typ") == "trial")


def welcome_used() -> bool:
    """이미 첫 구매 특가를 쓰고 난 이용자인지. HMAC 서명이라 값 위조로는 되돌릴 수 없다."""
    payload = verify_token(request.cookies.get(WELCOME_COOKIE))
    return bool(payload and payload.get("typ") == "welcome")


def phone_has_purchase(phone: str) -> bool:
    """같은 휴대폰 번호로 결제가 끝난 주문이 있는지 — 쿠키를 지운 우회를 서버 기록으로 막는다."""
    digits = re.sub(r"\D", "", str(phone or ""))
    if not digits:
        return False
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute(
                "SELECT 1 FROM payapp_orders WHERE phone = ? AND status IN ('paid', 'used') LIMIT 1",
                (digits,),
            ).fetchone()
        finally:
            conn.close()
    return row is not None


def first_purchase_eligible(phone=None) -> bool:
    """첫 정밀 리포트 특가(1,000원) 대상인지. 쿠키와 주문 기록을 모두 서버에서 확인한다."""
    if welcome_used():
        return False
    if phone and phone_has_purchase(phone):
        return False
    return True


def cookie_kwargs(max_age: int) -> dict:
    forwarded = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    secure = (
        request.is_secure
        or forwarded == "https"
        or os.environ.get("COOKIE_SECURE") == "1"
    )
    return {
        "max_age": max_age,
        "httponly": True,
        "samesite": "Lax",
        "secure": secure,
        "path": "/",
    }


def json_response(payload, status=200, pass_token=None, pass_max_age=None, set_trial=False, set_welcome=False):
    resp = make_response(jsonify(payload), status)
    if pass_token:
        resp.set_cookie(
            PASS_COOKIE,
            pass_token,
            **cookie_kwargs(int(pass_max_age or TRIAL_TTL)),
        )
    if set_trial:
        resp.set_cookie(TRIAL_COOKIE, sign_token(trial_payload()), **cookie_kwargs(TRIAL_TTL))
    if set_welcome:
        resp.set_cookie(WELCOME_COOKIE, sign_token(welcome_payload()), **cookie_kwargs(WELCOME_TTL))
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------- 커뮤니티 제보(사기 DB)
def report_identity():
    """제보자 식별: 세션 쿠키 + IP를 서버 비밀키로 해시한다(원문 IP·쿠키는 저장하지 않는다)."""
    forwarded = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    ip = forwarded or (request.remote_addr or "")
    session_id = (request.cookies.get(REPORT_SESSION_COOKIE) or "").strip()
    new_session = not session_id
    if new_session:
        session_id = secrets.token_urlsafe(16)
    seed = signing_secret()
    if isinstance(seed, bytes):
        seed = seed.hex()
    reporter_hash = hashlib.sha256(
        (seed + "|sid|" + session_id + "|" + ip).encode("utf-8")
    ).hexdigest()[:32]
    ip_hash = hashlib.sha256((seed + "|ip|" + ip).encode("utf-8")).hexdigest()[:32]
    return session_id, reporter_hash, ip_hash, new_session


def community_context(result, mode, text="", include_detail=True):
    """판독 결과에서 의심 번호·링크를 추출해 제보 DB와 대조하고 신고서 초안을 만든다."""
    suspects = scam_reports.extract_suspects(text, result)
    community = scam_reports.lookup_community(db_path(), suspects)
    suspects = scam_reports.attach_community(suspects, community)
    guide = scam_reports.build_report_guide(
        result, mode, suspects, include_detail=include_detail, community=community
    )
    return {
        "suspects": suspects,
        "community_reports": community,
        "report_guide": guide,
    }


# ---------------------------------------------------------------- 대기 중인 스캔(결제 후 즉시 열람용)
_PENDING: dict = {}
_PENDING_LOCK = threading.Lock()
PENDING_TTL = 60 * 60



def store_pending(result: dict, mode: str, text: str = "") -> str:
    scan_id = secrets.token_urlsafe(18)
    now = time.time()
    with _PENDING_LOCK:
        for key, value in list(_PENDING.items()):
            if now - value["ts"] > PENDING_TTL:
                _PENDING.pop(key, None)
        if len(_PENDING) > 500:
            oldest = sorted(_PENDING.items(), key=lambda kv: kv[1]["ts"])[:100]
            for key, _ in oldest:
                _PENDING.pop(key, None)
        _PENDING[scan_id] = {
            "result": result,
            "mode": mode,
            # 아주 긴 붙여넣기도 메모리에 그대로 두지 않는다(신고서 초안용 추출에만 쓰인다).
            "text": str(text or "")[:20000],
            "ts": now,
        }
    return scan_id


def peek_pending(scan_id):
    if not scan_id:
        return None
    with _PENDING_LOCK:
        value = _PENDING.get(scan_id)
    if not value or time.time() - value["ts"] > PENDING_TTL:
        return None
    return value


def take_pending(scan_id):
    if not scan_id:
        return None
    with _PENDING_LOCK:
        value = _PENDING.pop(scan_id, None)
    if not value or time.time() - value["ts"] > PENDING_TTL:
        return None
    return value


# ---------------------------------------------------------------- 페이앱 주문 저장(SQLite/PostgreSQL)
# `DATABASE_URL`(Neon PostgreSQL)이 있으면 영구 DB를 쓰고, 없으면 파일(SQLite)에 둔다.
# Render 무료 인스턴스는 디스크가 휘발성이라 파일 백엔드는 /tmp에 둔다. 이용권 자체는 서명 토큰이라
# DB가 사라져도 이미 발급된 패스는 유지되고, 사라지는 것은 아직 처리되지 않은 주문 기록뿐이다.
DEFAULT_DB_PATH = "/tmp/safecheck_payapp.db"
_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS payapp_orders (
    order_id     TEXT PRIMARY KEY,
    plan         TEXT NOT NULL,
    amount       INTEGER NOT NULL,
    phone        TEXT,
    status       TEXT NOT NULL DEFAULT 'pending',
    pay_state    TEXT,
    mul_no       TEXT,
    pay_type     TEXT,
    pay_date     TEXT,
    pass_token   TEXT,
    pass_payload TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT,
    used_at      TEXT,
    welcome      INTEGER NOT NULL DEFAULT 0
)
"""
_DB_LOCK = threading.Lock()
_SCHEMA_LOCK = threading.Lock()
_DB_READY: set = set()


def db_path() -> str:
    """DB 파일 경로. `SAFECHECK_DB` > 영속 디스크(`SAFECHECK_DATA_DIR`/`/var/data`) > /tmp."""
    configured = (os.environ.get("SAFECHECK_DB") or "").strip()
    if configured:
        return configured
    # Render Disk를 /var/data에 붙이면 재시작·재배포에도 주문·제보 기록이 남는다.
    candidates = [(os.environ.get("SAFECHECK_DATA_DIR") or "").strip(), "/var/data"]
    for candidate in candidates:
        if candidate and os.path.isdir(candidate) and os.access(candidate, os.W_OK):
            return os.path.join(candidate, "safecheck.db")
    return DEFAULT_DB_PATH


def _ensure_schema(conn, key: str) -> None:
    """테이블·인덱스·마이그레이션을 한 번만 준비한다(SQLite·PostgreSQL 공통)."""
    if key in _DB_READY:
        return
    with _SCHEMA_LOCK:
        if key in _DB_READY:
            return
        try:
            conn.executescript(_SCHEMA_SQL)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_payapp_orders_mul_no ON payapp_orders(mul_no)")
            # 가격 개편 전에 만들어진 DB에는 welcome 열이 없다 → 첫 구매 특가 기록을 남기려면 열을 더해 준다.
            if "welcome" not in db.table_columns(conn, "payapp_orders"):
                conn.execute("ALTER TABLE payapp_orders ADD COLUMN welcome INTEGER NOT NULL DEFAULT 0")
            conn.commit()
        except Exception:
            # 여러 워커가 동시에 처음 붙으면 CREATE TABLE이 겹질 수 있다. 이미 만들어졌는지 확인하고 넘어간다.
            try:
                conn.rollback()
                if "welcome" not in db.table_columns(conn, "payapp_orders"):
                    raise
                conn.commit()
            except Exception:
                raise
        _DB_READY.add(key)


def _connect():
    path = db_path()
    conn = db.connect(path)
    _ensure_schema(conn, db.backend_key(path))
    return conn


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_order(order_id):
    if not order_id:
        return None
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute("SELECT * FROM payapp_orders WHERE order_id = ?", (str(order_id),)).fetchone()
        finally:
            conn.close()
    return dict(row) if row else None


def find_order_by_mul_no(mul_no):
    if not mul_no:
        return None
    with _DB_LOCK:
        conn = _connect()
        try:
            row = conn.execute(
                "SELECT * FROM payapp_orders WHERE mul_no = ? ORDER BY created_at DESC LIMIT 1", (str(mul_no),)
            ).fetchone()
        finally:
            conn.close()
    return dict(row) if row else None


def create_order(order_id, plan, amount, phone, welcome=0):
    now = _now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(
                "INSERT INTO payapp_orders (order_id, plan, amount, phone, status, created_at, updated_at, welcome)"
                " VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
                (str(order_id), plan, int(amount), phone or "", now, now, 1 if welcome else 0),
            )
            conn.commit()
        finally:
            conn.close()


def update_order(order_id, **fields):
    if not order_id or not fields:
        return
    fields = {k: v for k, v in fields.items() if k in _ORDER_COLUMNS}
    if not fields:
        return
    fields["updated_at"] = _now_iso()
    keys = list(fields)
    sql = "UPDATE payapp_orders SET " + ", ".join(f"{k} = ?" for k in keys) + " WHERE order_id = ?"
    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(sql, [fields[k] for k in keys] + [str(order_id)])
            conn.commit()
        finally:
            conn.close()


_ORDER_COLUMNS = {
    "plan", "amount", "phone", "status", "pay_state", "mul_no", "pay_type", "pay_date",
    "pass_token", "pass_payload", "used_at", "welcome",
}


# ---------------------------------------------------------------- AI 분석
SCHEMA_HINT = """
반드시 아래 JSON 형식만 출력하라(코드블록·설명 문장 금지):
{
  "level": "danger" | "warn" | "safe",
  "score": 0~100 정수 (클수록 위험),
  "summary": "핵심 결론 2~3문장",
  "reasons": ["위험/안전 신호 한 줄 요약", "..."],
  "action": "지금 당장 해야 할 일 한 문장",
  "details": {
    "verdict_line": "한 줄 총평",
    "items": [
      {"title": "확인한 항목", "detail": "구체적 근거와 설명", "severity": "high" | "medium" | "low", "fix": "권장 수정·대응"}
    ],
    "next_steps": ["단계별 행동 지침", "..."]
  }
}
한국어로, 근거는 사진·텍스트에서 실제로 확인한 내용만 써라. 추측이면 "추정"이라고 밝혀라.
중요 원칙(오탐 방지): 정상 서류나 정상 안내를 사칭·위조로 과잉 판정하지 마라. 변조된 도메인, 개인 계좌 송금 요구, 악성 앱/원격제어 유도, 명백한 양식 모순 등 구체적 위조·사칭 증거가 확인되지 않았다면 절대 "사칭 서류입니다" 또는 "위조되었습니다"라고 단정하지 마라.
양식이 정상이고 뚜렷한 위험 신호가 없으면 level은 "safe"(score 0~25)로 판정하고, 파일만으로는 기관 서버 대조가 불가능해 추가 확인이 필요한 경우에는 "사칭"이라 단정하지 말고 "위조·사칭 신호는 확인되지 않았으나, 공식 홈페이지(정부24·홈택스·인터넷등기소 등)에서 문서확인번호로 최종 진위를 확인하세요"처럼 사실과 확인 한계를 구분해 안내하라.
"""

PROMPTS = {
    "smishing": (
        "너는 한국 스미싱·보이스피싱 탐지 전문가다. 문자/캡처에서 발신자 번호·이름, 본문에 포함된 링크 도메인, "
        "QR코드, 송금·인증 요구, 앱 설치 유도, 기관·가족 사칭 신호를 하나씩 짚어 위험도를 판정하라. "
        "링크는 도메인 철자 변조, 단축 URL, 해외 TLD, 공식 도메인과의 유사도를 근거로 평가하고, "
        "URL이 보이면 details.items에 '링크/도메인' 항목으로 따로 넣어라."
    ),
    "trade": (
        "너는 한국 중고거래·부업(재테크) 사기 탐지 전문가다. 당근마켓·번개장터·중고나라·인스타 DM·텔레그램 대화와 "
        "모집 공고를 읽고 다음 사기 수법을 하나씩 대조해 위험도를 판정하라.\n"
        "(1) 가짜 안전결제: 당근페이·네이버페이·토스·번개장터 안전결제를 사칭한 외부 링크와 가짜 결제 페이지, "
        "안전결제라며 링크로 유도하는 행위, 정상 앱 안에서만 결제되는 실제 절차와의 차이. "
        "(2) 선입금·예약금 유도: 물건을 보여 주기 전 입금 요구, 배송비·예약금을 먼저 달라는 요구, 계좌번호만 먼저 보내는 패턴. "
        "(3) 가짜 송금증: 입금 캡처·송금 확인증·잔액 캡처의 위조 징후, 입금 확인 전에 물건·계정을 넘기라는 요구. "
        "(4) 신분 위장: 사업자등록증·신분증·통장 사본을 신뢰 장치로 내미는 행위와 그 위조 가능성. "
        "(5) 부업·알바 사기: 팀미션·리뷰 알바·상품권 까기·쇼핑몰 결제 후 환급·고수익 보장·해외선물·코인 리딩방, "
        "수수료·보증금·예치금을 먼저 요구하는 구조, 텔레그램·오픈채팅으로 옮기자는 유도, 먹튀 쇼핑몰의 징후. "
        "근거는 화면에서 실제로 읽힌 문구·금액·계좌·링크 도메인으로만 제시하고, 확실하지 않으면 '추정'이라고 밝혀라. "
        "details.items에는 '안전결제 링크/도메인', '선입금·송금 유도', '신분·서류 위조 신호', '부업 구조' 같은 항목을 넣고, "
        "next_steps에는 거래를 중단하거나 안전하게 확인하는 구체적인 순서와 사기 의심 시 신고처(112·경찰청 사이버상담 182)를 넣어라."
    ),
    "realestate": (
        "너는 한국 부동산·전월세 계약 검토 전문가다. 등기부등본·건축물대장·전월세(임대차) 계약서를 읽고 "
        "전세·월세 사기 위험을 판정하라.\n"
        "(1) 등기 권리관계: 근저당·가압류·가처분·신탁등기·경매개시결정, 소유자와 임대인의 일치 여부, "
        "보증금 대비 채권최고액 비율, 공동담보·지상권·전세권 설정. "
        "(2) 계약 상대방: 대리인 계약 시 위임장·인감증명서, 법인 임대차의 법인등기부, 등기부등본 위조 징후. "
        "(3) 계약 조건: 보증금·차임·관리비 범위, 수선비·시설비 전가, 원상복구 범위, 계약금 반환·해지 조건, "
        "자동 갱신·독소 특약, 계약금을 현금으로 요구하는 행위. "
        "(4) 보호 장치: 전입신고·확정일자·보증금 반환보증(HUG·HF) 가입 조건, 잔금일 전 근저당 말소 확인. "
        "(5) 오탐 방지: 정상 등기부등본·건축물대장·계약서라면 위험 신호를 억지로 만들지 마라. 등기부 진위가 걱정될 때도 '위조 서류'로 단정하지 말고 인터넷등기소(iros.go.kr)에서 발급확인번호로 직접 대조하라고 안내하라. "
        "문서에 실제로 적힌 갑구·을구 내용·조항 번호·금액만 근거로 쓰고, 읽히지 않는 부분은 확인이 필요하다고 밝혀라. "
        "details.items에는 '등기 권리관계', '임대인·대리인 확인', '보증금 보호 장치', '특약·독소조항' 항목을 넣고, "
        "next_steps에는 잔금 전에 확인할 서류와 신고 절차를 순서대로 넣어라."
    ),
    "contract": (
        "너는 한국 계약서 검토 전문가다. 근로·프리랜서·용역·외주·합의서 등 계약서를 조항 단위로 읽어 "
        "일방적 해지권, 과도한 위약금, 책임 전가, 자동 갱신, 관할법원·분쟁 조항, "
        "모호한 이행 조건, 지식재산권·비밀유지·경업금지 과도 조항 같은 독소조항과 위법 소지를 찾아라. "
        "details.items에는 조항 원문(요약 인용)과 문제점, 수정 문구(fix)를 함께 넣어라."
    ),
    "official": (
        "너는 한국 공문서·고지서 진위 감별 전문가다. 법원 등기소·검찰·경찰 출석요구서, 과태료 고지서, "
        "국세청·지방세·건강보험공단·국민연금 안내문, 환급·체납·미납 통지서를 읽고 사칭 여부를 판정하라.\n"
        "(1) 발신기관: 기관명·로고·직인·문서번호·발신일·담당 부서·대표전화가 실제 기관 형식과 맞는지, "
        "문서에 적힌 전화번호와 공식 대표번호의 차이. "
        "(2) 링크·QR: .go.kr이 아닌 도메인, .go.kr 철자 변조, 단축 URL, 앱 설치·APK 다운로드 유도, "
        "정부24·홈택스·The건강보험 같은 공식 앱과 다른 경로로 유도하는지. "
        "(3) 요구 행위: 계좌번호로 직접 입금 요구, 개인정보·카드번호·인증번호 입력 요구, 원격제어 앱 설치, "
        "'미납 시 압류·구속' 같은 즉시 압박 표현, 환급·지원금을 미끼로 한 정보 입력. "
        "(4) 정상 절차와 대조: 실제 기관은 등기우편·공식 앱·홈페이지 고지서 조회로 안내하며, 문자 링크로 "
        "과태료를 걷거나 환급 계좌를 묻지 않는다는 점을 기준으로 판단하라. "
        "(5) 오탐 방지(필수): 정부24·홈택스·지자체·법원·건보공단 등의 실제 정상 공문서·고지서를 '사칭한 서류'라고 오판하면 안 된다. "
        "공식 기관명·문서확인번호(진위확인번호)·정상 .go.kr 도메인·정상 납부 계좌(가상계좌·국고수납 등)가 맞고 "
        "개인 계좌 입금 요구·비공식 링크·앱 설치 유도 같은 명확한 사칭 증거가 없다면, 절대 '사칭 서류'라고 쓰지 말고 'safe'(위험 신호 없음)로 판정하라. "
        "이미지만으로 100% 진위 확인이 어렵더라도 '사칭 의심'이라 단정하지 말고 '문서 양식상 위험 신호는 없으며, 정부24·홈택스 등 공식 사이트에서 문서확인번호로 최종 대조를 권장합니다'라고 안내하라. "
        "문서에서 실제로 읽힌 기관명·문서번호·계좌·도메인·금액만 근거로 쓰고, 사진이 흐리면 확인이 필요하다고 밝혀라. "
        "details.items에는 '발신기관·직인', '문서번호·금액', '링크/QR 도메인', '납부·환급 요구 방식' 항목을 넣고, "
        "next_steps에는 공식 번호로 직접 확인하는 방법(기관 대표번호·정부24·홈택스 조회)을 순서대로 넣어라."
    ),
}

# 견적서 판독은 중고거래·부업 사기 판독으로 대체했다. 예전 화면·링크·테스트가 보내는 "quote"는
# 같은 판독을 받도록 trade로 이어 준다.
MODE_ALIASES = {"quote": "trade", "estimate": "trade", "used": "trade", "job": "trade"}


def normalize_mode(mode) -> str:
    """들어온 mode를 지원하는 판독 모드 키로 맞춘다(모르면 빈 문자열)."""
    key = str(mode or "").strip().lower()
    key = MODE_ALIASES.get(key, key)
    return key if key in PROMPTS else ""


MAX_TOKENS = 2000

# ---------------------------------------------------------------- PDF 입력
# 제한값은 화면 안내 문구·README와 함께 맞춰 둔다.
PDF_MAX_BYTES = 15 * 1024 * 1024
PDF_MAX_PAGES = 10
PDF_RENDER_PAGES = 3  # 앞 3페이지는 그림으로 렌더링해 Vision에 함께 넘긴다
PDF_RENDER_DPI = 144
PDF_RENDER_MAX_WIDTH = 1500
PDF_RENDER_QUALITY = 88
PDF_TEXT_LIMIT = 12000  # 프롬프트에 넣을 추출 텍스트 최대 글자 수
PDF_TEXT_MIN_CHARS = 40  # 페이지당 이보다 적으면 스캔 이미지 페이지로 본다


class PdfScanError(Exception):
    """PDF 처리 실패를 화면에 보여 줄 한국어 안내로 바꿔 전달한다."""

    def __init__(self, message: str, code: str = "pdf_invalid", status: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status


def decode_pdf_payload(value: str) -> bytes:
    """data URL(data:application/pdf;base64,...) 또는 순수 base64 문자열 → bytes."""
    raw = str(value or "").strip()
    if not raw:
        return b""
    if raw.startswith("data:"):
        comma = raw.find(",")
        if comma == -1:
            raise PdfScanError("PDF 파일을 읽지 못했어요. 파일을 다시 선택해 주세요.", "pdf_invalid")
        meta = raw[:comma].lower()
        if ";base64" not in meta:
            raise PdfScanError(
                "PDF는 base64 형식으로 보내야 합니다. 파일을 다시 선택해 주세요.", "pdf_invalid"
            )
        raw = raw[comma + 1 :]
    raw = re.sub(r"\s+", "", raw)
    if not raw:
        raise PdfScanError("PDF 파일이 비어 있어요. 다른 파일을 선택해 주세요.", "pdf_empty")
    try:
        decoded = base64.b64decode(raw, validate=False)
    except (binascii.Error, ValueError):
        raise PdfScanError("PDF 파일을 읽지 못했어요. 파일이 손상됐는지 확인하고 다시 올려 주세요.", "pdf_invalid")
    if not decoded:
        raise PdfScanError(
            "PDF 파일을 읽지 못했어요. 파일이 손상됐는지 확인하고 다시 올려 주세요.", "pdf_invalid"
        )
    return decoded


def _pdf_size_mb(num_bytes: int) -> str:
    return f"{num_bytes / (1024 * 1024):.1f}MB"


def render_page_image(page) -> str:
    """PDF 한 페이지를 적정 해상도 JPEG(data URL)로 렌더링한다. 실패하면 빈 문자열."""
    zoom = PDF_RENDER_DPI / 72.0
    try:
        width = float(page.rect.width) or 0.0
    except Exception:
        width = 0.0
    if width > 0:
        zoom = min(zoom, PDF_RENDER_MAX_WIDTH / width)
    zoom = max(0.5, min(zoom, 3.0))
    try:
        pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), alpha=False, colorspace=fitz.csRGB)
    except Exception:
        return ""
    try:
        data = pix.tobytes("jpg", jpg_quality=PDF_RENDER_QUALITY)
        return "data:image/jpeg;base64," + base64.b64encode(data).decode("ascii")
    except Exception:
        pass
    try:
        data = pix.tobytes("png")
        return "data:image/png;base64," + base64.b64encode(data).decode("ascii")
    except Exception:
        return ""


def extract_pdf(pdf_bytes: bytes) -> dict:
    """PDF → {text, images, pages, rendered, scanned_pages}.

    텍스트가 있는 페이지는 글자를 뽑아 프롬프트에 넣고, 앞 PDF_RENDER_PAGES 페이지는 그림으로도
    렌더링해 Vision 모델이 표·금액·조항 배치를 직접 보게 한다. 글자가 거의 없는 스캔 PDF도
    같은 방식(렌더링)으로 처리되므로 별도 분기 없이 동작한다.
    """
    if fitz is None:
        raise PdfScanError(
            "PDF 판독 기능을 잠시 사용할 수 없습니다. 사진으로 올려 주시거나 잠시 뒤 다시 시도해 주세요.",
            "pdf_unavailable",
            503,
        )
    if not pdf_bytes:
        raise PdfScanError("PDF 파일이 비어 있어요. 다른 파일을 선택해 주세요.", "pdf_empty")
    if len(pdf_bytes) > PDF_MAX_BYTES:
        raise PdfScanError(
            "PDF 파일이 너무 커요(" + _pdf_size_mb(len(pdf_bytes)) + "). "
            + f"{_pdf_size_mb(PDF_MAX_BYTES)} 이하로 올려 주시거나 필요한 페이지만 나눠 올려 주세요.",
            "pdf_too_large",
            413,
        )
    if b"%PDF-" not in pdf_bytes[:1024]:
        raise PdfScanError(
            "PDF 파일로 보이지 않아요. 등기부등본·계약서·고지서 PDF인지 확인하고 다시 올려 주세요.", "pdf_invalid"
        )

    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    except Exception:
        raise PdfScanError(
            "PDF 파일을 열지 못했어요. 파일이 손상됐거나 암호가 걸려 있을 수 있어요.", "pdf_invalid"
        )
    try:
        if getattr(doc, "needs_pass", False):
            raise PdfScanError(
                "암호가 걸린 PDF예요. 암호를 풀거나 화면을 사진으로 찍어 올려 주세요.", "pdf_locked"
            )
        try:
            page_count = int(doc.page_count)
        except Exception:
            page_count = 0
        if page_count <= 0:
            raise PdfScanError("페이지가 없는 PDF예요. 다른 파일을 선택해 주세요.", "pdf_empty")
        if page_count > PDF_MAX_PAGES:
            raise PdfScanError(
                f"PDF는 한 번에 최대 {PDF_MAX_PAGES}페이지까지 판독할 수 있어요(이 파일은 {page_count}페이지). "
                "필요한 페이지만 나눠 올려 주세요.",
                "pdf_too_many_pages",
            )

        chunks = []
        images = []
        scanned_pages = 0
        for index in range(page_count):
            try:
                page = doc[index]
            except Exception:
                chunks.append("")
                continue
            try:
                page_text = (page.get_text("text") or "").strip()
            except Exception:
                page_text = ""
            if len(page_text) < PDF_TEXT_MIN_CHARS:
                scanned_pages += 1
            chunks.append(page_text)
            if len(images) < PDF_RENDER_PAGES:
                image = render_page_image(page)
                if image:
                    images.append(image)
    except PdfScanError:
        raise
    except Exception:
        raise PdfScanError(
            "PDF 내용을 읽는 중 문제가 생겼어요. 다른 PDF로 다시 시도해 주세요.", "pdf_unreadable"
        )
    finally:
        try:
            doc.close()
        except Exception:
            pass

    text_parts = [f"[{i + 1}페이지]\n{t}" for i, t in enumerate(chunks) if t]
    text = "\n\n".join(text_parts).strip()
    if len(text) > PDF_TEXT_LIMIT:
        text = text[:PDF_TEXT_LIMIT].rstrip() + "\n… (이하 생략)"
    if not text and not images:
        raise PdfScanError(
            "PDF에서 읽을 내용을 찾지 못했어요. 화면을 사진으로 찍어 올려 주세요.", "pdf_empty"
        )
    return {
        "text": text,
        "images": images,
        "pages": page_count,
        "rendered": len(images),
        "scanned_pages": scanned_pages,
    }


def pdf_source_note(pdf: dict) -> str:
    """모델에게 어떤 형태로 자료를 받았는지 알려 준다(추출 텍스트와 그림의 역할 구분)."""
    pages = pdf["pages"]
    rendered = pdf["rendered"]
    note = f"[입력: PDF 전체 {pages}페이지 중 앞 {rendered}페이지를 이미지로 함께 받았고, 전체 페이지의 추출 텍스트를 아래에 붙였다."
    if pdf["scanned_pages"]:
        note += " 글자가 거의 없는 스캔 페이지가 있으니 이미지에서 직접 읽어라."
    note += " 표·금액·조항 번호처럼 배치가 중요한 내용은 이미지에서 확인하고, 이미지에 없는 페이지는 추출 텍스트로 판단하라.]"
    return note


def normalize_images(images) -> list:
    """str/list 어느 쪽으로 들어와도 data URL 문자열 목록으로 맞춘다."""
    if not images:
        return []
    if isinstance(images, str):
        images = [images]
    out = []
    for image in images:
        value = str(image or "").strip()
        if not value:
            continue
        if not value.startswith("data:"):
            value = "data:image/jpeg;base64," + value
        out.append(value)
    return out


def build_content(mode: str, text: str, images, source_note: str = ""):
    prompt = PROMPTS.get(normalize_mode(mode) or "smishing", PROMPTS["smishing"]) + "\n" + SCHEMA_HINT
    if source_note:
        prompt += "\n\n" + source_note
    if text:
        prompt += f"\n\n[입력 텍스트]\n{text}"
    content = [{"type": "text", "text": prompt}]
    for image_url in normalize_images(images):
        content.append({"type": "image_url", "image_url": {"url": image_url, "detail": "high"}})
    return content


def parse_model_json(raw: str) -> dict:
    raw = (raw or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw).strip()
    try:
        return json.loads(raw)
    except ValueError:
        start, end = raw.find("{"), raw.rfind("}")
        if start != -1 and end > start:
            return json.loads(raw[start : end + 1])
        raise


def run_analysis(mode: str, text: str, images=None, source_note: str = ""):
    """(result, None) 또는 (None, (message, status)). images는 str 또는 data URL 목록."""
    if not openai_key():
        return None, ("OPENAI_API_KEY 환경변수가 설정되지 않았습니다.", 500)
    try:
        r = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {openai_key()}",
                "Content-Type": "application/json",
            },
            json={
                "model": "gpt-4o-mini",
                "response_format": {"type": "json_object"},
                "messages": [{"role": "user", "content": build_content(mode, text, images, source_note)}],
                "max_tokens": MAX_TOKENS,
                "temperature": 0.2,
            },
            timeout=60,
        )
    except requests.RequestException as exc:
        return None, (f"AI 서버 연결 실패: {exc}", 502)

    if r.status_code != 200:
        try:
            err = r.json().get("error") or {}
        except ValueError:
            err = {}
        code = str(err.get("code") or "")
        etype = str(err.get("type") or "")
        detail = str(err.get("message") or "")
        if code in ("credit_balance_exhausted", "insufficient_quota") or etype == "insufficient_quota":
            return None, ("AI 판독량이 일시적으로 소진되었습니다. 잠시 뒤 다시 시도해 주세요.", 503)
        if r.status_code == 401:
            return None, ("AI 서비스 키 인증에 실패했습니다. 관리자에게 알려 주세요.", 503)
        if r.status_code == 429:
            return None, ("요청이 몰려 잠시 지연되고 있습니다. 30초 뒤 다시 시도해 주세요.", 503)
        if r.status_code == 400 and ("image" in detail.lower() or "base64" in detail.lower()):
            return None, ("이미지를 읽지 못했습니다. 다른 사진으로 다시 시도해 주세요.", 400)
        if r.status_code >= 500:
            return None, ("AI 서버가 잠시 응답하지 않습니다. 잠시 뒤 다시 시도해 주세요.", 502)
        return None, ("AI 분석에 실패했습니다. 입력 내용을 확인하고 다시 시도해 주세요.", 502)
    try:
        raw = r.json()["choices"][0]["message"]["content"]
        result = parse_model_json(raw)
    except (ValueError, KeyError, TypeError, IndexError):
        return None, ("AI 응답을 해석하지 못했습니다. 다시 시도해 주세요.", 502)

    if not isinstance(result, dict):
        return None, ("AI 응답 형식이 올바르지 않습니다.", 502)

    result.setdefault("level", "warn")
    if result["level"] not in ("danger", "warn", "safe"):
        result["level"] = "warn"
    try:
        result["score"] = max(0, min(100, int(result.get("score", 0))))
    except (TypeError, ValueError):
        result["score"] = 0
    if isinstance(result.get("reasons"), str):
        result["reasons"] = [result["reasons"]]
    if not isinstance(result.get("reasons"), list):
        result["reasons"] = []
    if not isinstance(result.get("details"), dict):
        result["details"] = {}
    details = result["details"]
    if not isinstance(details.get("items"), list):
        details["items"] = []
    if not isinstance(details.get("next_steps"), list):
        details["next_steps"] = []
    return result, None


def build_preview(result: dict) -> dict:
    """무료 맛보기: 위험도·점수 + 2줄 요약만. 세부 근거·조치안은 잠금."""
    summary = str(result.get("summary") or "").strip()
    lines = [line.strip() for line in re.split(r"[\r\n]+", summary) if line.strip()]
    if len(lines) <= 1 and lines:
        sentences = [s.strip() for s in re.split(r"(?<=[.!?。])\s+", lines[0]) if s.strip()]
        if len(sentences) > 1:
            lines = sentences
    preview_text = " ".join(lines[:2]).strip()
    limit = 150
    if len(preview_text) > limit:
        preview_text = preview_text[: limit - 1].rstrip() + "…"
    return {
        "level": result.get("level", "warn"),
        "score": result.get("score", 0),
        "summary": preview_text,
        "reason_count": len(result.get("reasons") or []),
        "detail_count": len((result.get("details") or {}).get("items") or []),
        "redacted": True,
    }


# ---------------------------------------------------------------- 라우트
def serve_index():
    return send_from_directory("public", "index.html")


# ---------------------------------------------------------------- SEO 파일
# static_folder="public"의 기본 URL은 /public 이라, 검색엔진이 찾는 루트 경로(/robots.txt,
# /sitemap.xml)는 명시적 라우트로 내려 준다.
def _seo_file(filename: str, mimetype: str):
    resp = make_response(send_from_directory("public", filename, mimetype=mimetype))
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


@app.get("/robots.txt")
def robots_txt():
    return _seo_file("robots.txt", "text/plain")


@app.get("/sitemap.xml")
def sitemap_xml():
    return _seo_file("sitemap.xml", "application/xml")


@app.route("/", methods=["GET", "POST"])
def index():
    # skip_cstpage=y 로 결제를 마치면 페이앱이 returnurl(?payapp_order=...)로 POST를 보낸다.
    # POST 본문은 브라우저 새로고침 시 재전송되므로, 주문번호를 확인해 GET으로 돌려세운다.
    if request.method == "POST":
        order_id = request.args.get("payapp_order") or request.form.get("var1") or ""
        if order_id:
            return redirect("/?payapp_order=" + quote(str(order_id), safe=""), code=303)
        return redirect("/", code=303)
    return serve_index()


@app.get("/payment/success")
def payment_success():
    # 예전 결제창 복귀 주소. 지금은 페이앱이 "?payapp_order=..."로 돌려보낸다. 남은 링크 대비용.
    return serve_index()


@app.get("/payment/fail")
def payment_fail():
    return serve_index()


@app.get("/api/health")
def health():
    # db: 지금 이 인스턴스가 쓰는 저장소(sqlite=로컬 파일, postgres=Neon 영구 DB). 비밀값은 담지 않는다.
    body = {"ok": True, "service": "safecheck", "db": db.backend_name(), "time": int(time.time())}
    if request.args.get("db") == "1":
        # ?db=1 일 때만 실제 연결을 확인한다(헬스체크 빈도에 DB 연결을 쓰지 않도록).
        body["dbOk"] = db.ping()
    return jsonify(**body)


@app.errorhandler(413)
def payload_too_large(_err):
    return json_response(
        {
            "ok": False,
            "code": "file_too_large",
            "error": "파일이 너무 큽니다. 사진은 10MB, PDF는 15MB 이하로 올려 주세요.",
        },
        413,
    )


@app.get("/api/config")
def config():
    eligible = first_purchase_eligible()
    return json_response(
        {
            "ok": True,
            "payappConfigured": payapp_configured(),
            "aiConfigured": bool(openai_key()),
            "trialAvailable": not trial_used(),
            # 첫 정밀 리포트 가격은 서버가 확정한다(쿠키를 고쳐도 1,000원을 다시 쓰지 못한다).
            "firstPurchaseEligible": eligible,
            "singlePrice": WELCOME_PRICE if eligible else SINGLE_PRICE,
            "pdf": {
                "maxPages": PDF_MAX_PAGES,
                "maxMb": PDF_MAX_BYTES // (1024 * 1024),
                "renderPages": PDF_RENDER_PAGES,
                "supported": fitz is not None,
            },
            "pricing": _pricing(),
            "pass": pass_status(verify_token(request_pass_token())),
        }
    )


@app.get("/api/pass")
def get_pass():
    payload = verify_token(request_pass_token())
    return json_response({"ok": True, "pass": pass_status(payload)})


@app.post("/api/analyze")
def analyze():
    """사진(base64)·PDF 파일·텍스트를 판독. 무료 1회는 요약만, 패스 보유 시 정밀 리포트 전체."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        # multipart/form-data(파일 첨부)로 들어온 경우도 받아 준다.
        data = request.form.to_dict() if request.form else {}
    # 예전 "quote"(견적서) 값은 trade(중고거래·부업)로 이어 받는다.
    mode = normalize_mode(data.get("mode")) or "smishing"
    text = (data.get("text") or "").strip()
    image_b64 = data.get("image") or ""
    scan_id = data.get("scanId") or ""

    pdf_bytes = b""
    pdf_value = data.get("pdf") or ""
    uploaded = request.files.get("pdf") or request.files.get("file")
    if uploaded is not None:
        pdf_bytes = uploaded.read(PDF_MAX_BYTES + 1)
    elif pdf_value:
        try:
            pdf_bytes = decode_pdf_payload(pdf_value)
        except PdfScanError as exc:
            return json_response({"ok": False, "code": exc.code, "error": exc.message}, exc.status)

    if not text and not image_b64 and not pdf_bytes and not scan_id:
        return json_response(
            {"ok": False, "code": "empty_input", "error": "사진이나 PDF 파일을 올리거나 내용을 입력해 주세요."}, 400
        )

    payload = active_pass()

    # 결제 직후 같은 스캔을 다시 열람하는 경우 — AI 재호출 없이 저장된 결과를 사용
    if scan_id:
        pending = peek_pending(scan_id)
        if pending:
            if payload:
                take_pending(scan_id)
                extras = community_context(pending["result"], pending["mode"], pending.get("text", ""))
                return _grant_full(payload, pending["result"], extras)
            preview = build_preview(pending["result"])
            preview["scanId"] = scan_id
            teaser = community_context(
                pending["result"], pending["mode"], pending.get("text", ""), include_detail=False
            )
            body = {
                "ok": True,
                "access": "preview",
                "preview": preview,
                "paywall": {"reason": "trial_used" if trial_used() else "trial", "pricing": _pricing()},
            }
            body.update(teaser)
            return json_response(body)
        # 결제 후 돌아왔지만 임시 보관(1시간)이 지난 스캔이면 사진·PDF를 다시 받아야 한다.
        if not text and not image_b64 and not pdf_bytes:
            return json_response(
                {
                    "ok": False,
                    "code": "scan_expired",
                    "error": "이전 판독 결과가 만료되었습니다. 사진이나 PDF를 다시 올려 주세요.",
                },
                410,
            )

    # 이미 무료 맛보기를 쓴 사용자: AI 호출 전에 결제 안내 (비용 절감)
    if not payload and trial_used():
        return json_response(
            {
                "ok": False,
                "code": "payment_required",
                "error": "무료 맛보기를 이미 사용하셨어요. 정밀 리포트를 열려면 이용권이 필요합니다.",
                "paywall": {"reason": "trial_used", "pricing": _pricing()},
            },
            402,
        )

    # PDF는 결제 필요 여부를 확인한 뒤에 처리한다(렌더링·텍스트 추출은 비싼 작업).
    images = [image_b64] if image_b64 else []
    source_note = ""
    if pdf_bytes:
        try:
            pdf = extract_pdf(pdf_bytes)
        except PdfScanError as exc:
            return json_response({"ok": False, "code": exc.code, "error": exc.message}, exc.status)
        if pdf["text"]:
            text = (text + "\n\n" + pdf["text"]).strip() if text else pdf["text"]
        images.extend(pdf["images"])
        source_note = pdf_source_note(pdf)

    if not text and not images:
        return json_response(
            {"ok": False, "code": "empty_input", "error": "사진이나 PDF 파일을 올리거나 내용을 입력해 주세요."}, 400
        )

    result, error = run_analysis(mode, text, images, source_note)
    if error:
        message, status = error
        return json_response({"ok": False, "error": message}, status)

    if payload:
        return _grant_full(payload, result, community_context(result, mode, text))

    # 첫 무료 맛보기
    new_scan_id = store_pending(result, mode, text)
    preview = build_preview(result)
    preview["scanId"] = new_scan_id
    body = {
        "ok": True,
        "access": "preview",
        "preview": preview,
        "paywall": {"reason": "trial", "pricing": _pricing()},
    }
    body.update(community_context(result, mode, text, include_detail=False))
    return json_response(body, set_trial=True)


@app.post("/api/report-scam")
def report_scam():
    """추출된 의심 번호·도메인·계좌를 세이프체크 사기 DB에 제보한다.

    저장하는 것은 정규화된 의심 값뿐이며, 문자·서류·대화 원문은 저장하지 않는다.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = request.form.to_dict() if request.form else {}
    targets = data.get("targets")
    if targets is None and (data.get("type") or data.get("value")):
        targets = [{"type": data.get("type"), "value": data.get("value")}]
    mode = scam_reports.normalize_mode(data.get("mode"))

    session_id, reporter_hash, ip_hash, new_session = report_identity()
    try:
        stored = scam_reports.submit_reports(db_path(), targets, mode, reporter_hash, ip_hash)
    except scam_reports.ReportError as exc:
        resp = json_response({"ok": False, "code": exc.code, "error": exc.message}, exc.status)
        if new_session:
            resp.set_cookie(REPORT_SESSION_COOKIE, session_id, **cookie_kwargs(REPORT_SESSION_TTL))
        return resp

    normalized = []
    for item in (targets or []):
        if isinstance(item, dict):
            target = scam_reports.normalize_target(item.get("type"), item.get("value"))
            if target:
                normalized.append({
                    "type": target["type"],
                    "value": target["value"] or target["masked"],
                    "key": target["key"],
                })
    community = scam_reports.lookup_community(db_path(), normalized)
    suspects = scam_reports.attach_community(normalized, community)

    if stored["saved"]:
        message = "제보해 주셔서 고마워요. 같은 번호·링크를 받은 다른 이용자에게 경고 배지로 보여집니다."
    else:
        message = "이미 제보된 대상이에요. 같은 대상의 중복 제보는 새로 세지 않았습니다."
    resp = json_response(
        {
            "ok": True,
            "saved": stored["saved"],
            "duplicates": stored["duplicates"],
            "targets": stored["targets"],
            "suspects": suspects,
            "community_reports": community,
            "message": message,
        }
    )
    if new_session:
        resp.set_cookie(REPORT_SESSION_COOKIE, session_id, **cookie_kwargs(REPORT_SESSION_TTL))
    return resp


def _pricing() -> dict:
    """요금표. single은 정가(amount)와 이 이용자에게 적용되는 실제 가격(price)을 함께 준다."""
    eligible = first_purchase_eligible()
    plans = {}
    for plan, spec in PLANS.items():
        item = {
            "name": spec["name"],
            "amount": int(spec["amount"]),
            "credits": spec["credits"],
            "days": spec["days"],
            "price": int(spec["amount"]),
        }
        if plan == "single":
            item["welcomeAmount"] = WELCOME_PRICE
            item["price"] = WELCOME_PRICE if eligible else SINGLE_PRICE
        plans[plan] = item
    return plans


def _grant_full(payload: dict, result: dict, extras=None):
    """정밀 리포트 지급. 1회권이면 크레딧 1개 차감 후 갱신 토큰 재발급."""
    extras = dict(extras or {})
    info = pass_status(payload)
    if normalize_plan(payload.get("plan")) == "single":
        remaining = int(payload.get("credits") or 0) - 1
        if remaining >= 0:
            updated = dict(payload)
            updated["credits"] = remaining
            updated["iat"] = int(time.time())
            token = sign_token(updated)
            _consume_order(payload.get("oid"))
            body = {
                "ok": True,
                "access": "full",
                "result": result,
                "pass": pass_status(updated),
            }
            body.update(extras)
            return json_response(
                body,
                pass_token=token,
                pass_max_age=max(0, int(updated["exp"]) - int(time.time())),
            )
    body = {"ok": True, "access": "full", "result": result, "pass": info}
    body.update(extras)
    return json_response(
        body,
        pass_token=sign_token(payload),
        pass_max_age=max(0, int(payload["exp"]) - int(time.time())),
    )


def _consume_order(order_id):
    """1회권이 실제로 쓰였음을 주문 기록에 남긴다(같은 주문으로 크레딧을 다시 받지 못하게)."""
    if not order_id:
        return
    order = get_order(order_id)
    if order and order["status"] == "paid":
        update_order(order_id, status="used", used_at=_now_iso())


# ---------------------------------------------------------------- 페이앱 결제
def call_payapp(payload: dict) -> dict:
    """페이앱 REST API 호출. 응답은 URL-encoded KEY=VALUE 문자열이다."""
    try:
        r = requests.post(PAYAPP_API_URL, data=payload, timeout=20)
    except requests.RequestException as exc:
        return {"state": "0", "errorMessage": f"결제 서버 연결 실패: {exc}", "errno": "99999"}
    parsed = parse_qs((r.text or "").strip(), keep_blank_values=True)
    result = {k: str(v[0]).strip() for k, v in parsed.items()}
    if not result:
        result = {"state": "0", "errorMessage": f"결제 서버 응답을 해석하지 못했습니다. (HTTP {r.status_code})"}
    result.setdefault("state", "0")
    return result


def _hash_related_error(result: dict) -> bool:
    """해시/타임스탬프(requestdate)를 요구하지 않는 계정도 있어, 그 오류일 때만 빼고 재시도한다."""
    code = str(result.get("errno") or result.get("errorCode") or "")
    message = str(result.get("errorMessage") or "").lower()
    return code in ("70010", "70020") or "hash" in message or "requestdate" in message


@app.post("/api/payapp/request")
def payapp_request():
    """이용권 결제 요청 → 페이앱 결제창 URL 반환."""
    data = request.get_json(silent=True) or {}
    plan_key = str(data.get("plan") or "").strip().lower()
    plan = plan_key if plan_key in PLANS else ""
    if not plan:
        return json_response(
            {"ok": False, "code": "invalid_plan", "error": "이용권 종류를 선택해 주세요."}, 400
        )

    phone = re.sub(r"\D", "", str(data.get("phone") or ""))
    if phone.startswith("82") and len(phone) == 12:
        phone = "0" + phone[2:]
    if not re.fullmatch(r"01[016789]\d{7,8}", phone):
        return json_response(
            {
                "ok": False,
                "code": "invalid_phone",
                "error": "결제 안내를 받을 휴대폰 번호를 정확히 입력해 주세요. (예: 010-1234-5678)",
            },
            400,
        )

    if not payapp_configured():
        return json_response(
            {"ok": False, "code": "payapp_unconfigured", "error": "결제 연동 정보가 아직 준비되지 않았습니다. 잠시 후 다시 시도해 주세요."},
            503,
        )

    spec = PLANS[plan]
    # 금액은 클라이언트가 보낸 값이 아니라 서버가 판정한다(첫 구매 특가 여부 포함).
    welcome = plan == "single" and first_purchase_eligible(phone)
    amount = WELCOME_PRICE if welcome else int(spec["amount"])
    order_id = "SC" + datetime.now(KST).strftime("%Y%m%d%H%M%S") + "-" + plan + "-" + secrets.token_hex(4)
    create_order(order_id, plan, amount, phone, welcome=1 if welcome else 0)

    base = public_base_url()
    stamp = datetime.now(KST).strftime("%Y%m%d%H%M%S")
    payload = {
        "cmd": "payrequest",
        "userid": payapp_userid(),
        "goodname": spec["goodname"],
        "price": str(amount),
        "recvphone": phone,
        "feedbackurl": base + "/api/payapp/feedback",
        "returnurl": base + "/?payapp_order=" + quote(order_id, safe=""),
        "var1": order_id,
        "var2": plan,
        "smsuse": "n",
        "checkretry": "y",
        "skip_cstpage": "y",
        "requestdate": stamp,
        "hash": payapp_hash(payapp_userid(), stamp),
    }
    result = call_payapp(payload)
    if result.get("state") != "1" and _hash_related_error(result):
        payload.pop("requestdate", None)
        payload.pop("hash", None)
        result = call_payapp(payload)

    if result.get("state") != "1":
        message = result.get("errorMessage") or "결제 요청을 만들지 못했습니다."
        app.logger.warning(
            "payapp payrequest failed: order=%s errno=%s msg=%s",
            order_id,
            result.get("errno") or result.get("errorCode") or "",
            message,
        )
        update_order(order_id, status="request_failed", pay_state=str(result.get("state") or ""))
        return json_response(
            {"ok": False, "code": "payapp_request_failed", "error": message, "orderId": order_id}, 502
        )

    pay_url = result.get("payurl") or ""
    mul_no = str(result.get("mul_no") or "")
    if not pay_url:
        update_order(order_id, status="request_failed")
        return json_response(
            {"ok": False, "code": "payapp_no_payurl", "error": "결제 페이지 주소를 받지 못했습니다. 잠시 후 다시 시도해 주세요."},
            502,
        )

    update_order(order_id, mul_no=mul_no or None, status="pending")
    return json_response(
        {
            "ok": True,
            "orderId": order_id,
            "payUrl": pay_url,
            "mulNo": mul_no,
            "plan": plan,
            "planName": spec["name"],
            "amount": amount,
            "originalAmount": int(spec["amount"]),
            "welcomePrice": bool(welcome),
        }
    )


@app.post("/api/payapp/feedback")
def payapp_feedback():
    """페이앱 서버의 결제 결과 웹노티. 반드시 HTTP 200 + 평문 SUCCESS/FAIL로 응답한다(리다이렉트 금지)."""

    def plain(body: str, status: int = 200):
        resp = make_response(body, status)
        resp.headers["Content-Type"] = "text/plain; charset=utf-8"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    form = request.form if request.form else (request.get_json(silent=True) or {})
    form = {str(k): "" if v is None else str(v) for k, v in dict(form).items()}

    if not payapp_configured():
        app.logger.warning("payapp feedback received but PAYAPP env vars are not configured")
        return plain("FAIL")

    userid = form.get("userid", "")
    linkkey = form.get("linkkey", "")
    linkval = form.get("linkval", "")
    auth_ok = (
        _same(userid, payapp_userid())
        and _same(linkkey, payapp_linkkey())
        and _same(linkval, payapp_linkval())
    )
    if not auth_ok:
        app.logger.warning("payapp feedback rejected: auth mismatch (userid=%r mul_no=%r)", userid, form.get("mul_no"))
        return plain("FAIL")

    responsedate = form.get("responsedate") or ""
    hash_value = (form.get("hash") or "").strip().lower()
    if responsedate and hash_value:
        expected = payapp_hash(userid, responsedate).lower()
        if not _same(hash_value, expected):
            app.logger.warning("payapp feedback rejected: hash mismatch (mul_no=%r)", form.get("mul_no"))
            return plain("FAIL")

    order = get_order(form.get("var1"))
    if not order:
        order = find_order_by_mul_no(form.get("mul_no"))
    if not order:
        # 기록이 없으면 다시 받아도 결과가 같다. 재시도(최대 10회)를 끝내기 위해 SUCCESS로 닫는다.
        app.logger.warning("payapp feedback for unknown order: var1=%r mul_no=%r", form.get("var1"), form.get("mul_no"))
        return plain("SUCCESS")

    order_id = order["order_id"]
    try:
        price = int(str(form.get("price") or "").strip() or 0)
    except ValueError:
        price = -1
    order_amount = int(order["amount"])
    # 주문에 기록된 금액은 그 주문을 만들 때의 요금표(1,000/1,900/6,900원) 안에 있어야 한다.
    plan_key = normalize_plan(order["plan"])
    allowed_amounts = set(PLANS.get(plan_key, {}).get("amounts") or ())
    welcome_order = bool(int(order.get("welcome") or 0))
    if not allowed_amounts or order_amount not in allowed_amounts:
        app.logger.warning(
            "payapp feedback rejected: order amount out of current price table: order=%s plan=%r amount=%s",
            order_id, order["plan"], order_amount,
        )
        update_order(order_id, status="amount_mismatch", pay_state=form.get("pay_state") or "")
        return plain("SUCCESS")
    if plan_key == "single" and order_amount == WELCOME_PRICE and not welcome_order:
        # 첫 구매 특가로 기록되지 않은 주문에 특가 금액이 오면 승인하지 않는다.
        app.logger.warning("payapp feedback rejected: welcome price without welcome order: order=%s", order_id)
        update_order(order_id, status="amount_mismatch", pay_state=form.get("pay_state") or "")
        return plain("SUCCESS")
    if price != order_amount:
        app.logger.warning(
            "payapp feedback amount mismatch: order=%s expected=%s got=%r", order_id, order_amount, form.get("price")
        )
        update_order(order_id, status="amount_mismatch", pay_state=form.get("pay_state") or "")
        return plain("SUCCESS")

    pay_state = (form.get("pay_state") or "").strip()
    mul_no = str(form.get("mul_no") or order.get("mul_no") or "")
    fields = {"pay_state": pay_state}
    if mul_no:
        fields["mul_no"] = mul_no
    if pay_state == "4":
        fields.update(status="paid", pay_type=form.get("pay_type") or "", pay_date=form.get("pay_date") or "")
    elif pay_state in ("8", "32"):
        if order["status"] != "paid":
            fields["status"] = "cancel_requested"
    elif pay_state in ("9", "64"):
        fields["status"] = "canceled"
    elif pay_state in ("70", "71"):
        fields["status"] = "partial_canceled"
    elif pay_state == "10":
        fields["status"] = "waiting_deposit"
    update_order(order_id, **fields)
    return plain("SUCCESS")


@app.get("/api/payapp/status")
def payapp_status():
    """결제창에서 돌아온 뒤 주문 상태 확인 → 결제 완료면 서명된 이용권 토큰·쿠키 발급."""
    order_id = (request.args.get("order_id") or "").strip()
    if not order_id:
        return json_response({"ok": False, "code": "missing_order", "error": "주문번호가 없습니다."}, 400)

    order = get_order(order_id)
    if not order:
        return json_response(
            {"ok": False, "code": "order_not_found", "error": "주문을 찾을 수 없습니다. 고객센터 이메일(h_yz1314@naver.com)로 알려 주세요."},
            404,
        )

    plan = normalize_plan(order["plan"])
    status = order["status"]

    if status == "used":
        # 1회권을 이미 사용한 주문: 토큰을 새로 주지 않는다(재사용 방지).
        return json_response(
            {
                "ok": True,
                "paid": True,
                "used": True,
                "status": status,
                "orderId": order_id,
                "plan": plan or order["plan"],
                "pass": {"active": False, "plan": plan or order["plan"], "credits": 0, "expiresAt": None, "daysLeft": 0},
            },
            set_welcome=True,
        )

    if status != "paid" or not plan:
        return json_response(
            {
                "ok": True,
                "paid": False,
                "status": status,
                "orderId": order_id,
                "plan": plan or order["plan"],
            }
        )

    token = order.get("pass_token") or ""
    payload = verify_token(token) if token else None
    if not payload:
        # 저장된 토큰이 없거나(첫 확인) 서명 키가 바뀌어 검증이 안 될 때: 최초 발급한 권리를 그대로 다시 서명한다.
        stored = None
        if order.get("pass_payload"):
            try:
                stored = json.loads(order["pass_payload"])
            except (TypeError, ValueError):
                stored = None
        if isinstance(stored, dict) and int(stored.get("exp", 0)) > int(time.time()):
            payload = stored
        else:
            payload = pass_payload(plan, order_id=order_id)
        token = sign_token(payload)
        update_order(order_id, pass_token=token, pass_payload=json.dumps(payload, separators=(",", ":")))

    info = pass_status(payload)
    max_age = max(0, int(payload["exp"]) - int(time.time()))
    body = {
        "ok": True,
        "paid": True,
        "status": status,
        "orderId": order_id,
        "plan": plan,
        "planName": PLANS[plan]["name"],
        "amount": int(order["amount"]),
        "welcomePrice": bool(int(order.get("welcome") or 0)),
        "payType": order.get("pay_type") or "",
        "payDate": order.get("pay_date") or "",
        "pass": info,
        "token": token,
    }
    # 유료 결제를 마쳤으므로 첫 구매 특가 소진 표시를 발급한다(다음부터 1,900원).
    return json_response(body, pass_token=token, pass_max_age=max_age, set_welcome=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=bool(os.environ.get("FLASK_DEBUG")))
