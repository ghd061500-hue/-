"""세이프체크 (SafeCheck) — 유료 판독 서버.

구조 요약
- 무료 맛보기 1회: 위험도/점수 + 2줄 요약만 공개 (HMAC 서명 쿠키로 1회 제한)
- 유료 열람: 3,900원 1회 정밀 리포트 / 4,900원 30일 무제한 패스
- 결제: 페이앱(PayApp) REST API v2 — payrequest로 결제창을 만들고, feedbackurl 웹노티로
  승인 결과를 받아 SQLite 주문 기록에 반영한다. 결제창 복귀 후에는 status API로 이용권을 발급한다.
- 패스는 HMAC 서명 토큰(쿠키 + X-Pass-Token)으로 발급되어 Render가 재시작해도 유지된다.
- 입력은 사진(base64)뿐 아니라 PDF 파일도 받는다. PDF는 텍스트를 추출하고 앞 몇 페이지를
  그림으로 렌더링해 Vision 모델에 함께 넘긴다(스캔 PDF·표·견적서 레이아웃 대응).
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote

import requests
from flask import Flask, jsonify, make_response, redirect, request, send_from_directory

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

PLANS = {
    "single": {
        "plan": "single",
        "name": "1회 정밀 판독 리포트",
        "goodname": "세이프체크 1회 정밀 판독",
        "amount": 3900,
        "days": 0,
        "credits": 1,
        "credit_valid_days": 30,
    },
    "pass30": {
        "plan": "pass30",
        "name": "가족 안심 패스 (30일)",
        "goodname": "세이프체크 30일 무제한 패스",
        "amount": 4900,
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


def json_response(payload, status=200, pass_token=None, pass_max_age=None, set_trial=False):
    resp = make_response(jsonify(payload), status)
    if pass_token:
        resp.set_cookie(
            PASS_COOKIE,
            pass_token,
            **cookie_kwargs(int(pass_max_age or TRIAL_TTL)),
        )
    if set_trial:
        resp.set_cookie(TRIAL_COOKIE, sign_token(trial_payload()), **cookie_kwargs(TRIAL_TTL))
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------- 대기 중인 스캔(결제 후 즉시 열람용)
_PENDING: dict = {}
_PENDING_LOCK = threading.Lock()
PENDING_TTL = 60 * 60



def store_pending(result: dict, mode: str) -> str:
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
        _PENDING[scan_id] = {"result": result, "mode": mode, "ts": now}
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


# ---------------------------------------------------------------- 페이앱 주문 저장(SQLite)
# Render 무료 인스턴스는 디스크가 휘발성이라 /tmp에 둔다. 이용권 자체는 서명 토큰이라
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
    used_at      TEXT
)
"""
_DB_LOCK = threading.Lock()
_DB_READY: set = set()


def db_path() -> str:
    return (os.environ.get("SAFECHECK_DB") or "").strip() or DEFAULT_DB_PATH


def _connect():
    path = db_path()
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    if path not in _DB_READY:
        conn.execute(_SCHEMA_SQL)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_payapp_orders_mul_no ON payapp_orders(mul_no)")
        conn.commit()
        _DB_READY.add(path)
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


def create_order(order_id, plan, amount, phone):
    now = _now_iso()
    with _DB_LOCK:
        conn = _connect()
        try:
            conn.execute(
                "INSERT INTO payapp_orders (order_id, plan, amount, phone, status, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, 'pending', ?, ?)",
                (str(order_id), plan, int(amount), phone or "", now, now),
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
    "pass_token", "pass_payload", "used_at",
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
"""

PROMPTS = {
    "smishing": (
        "너는 한국 스미싱·보이스피싱 탐지 전문가다. 문자/캡처에서 발신자 번호·이름, 본문에 포함된 링크 도메인, "
        "QR코드, 송금·인증 요구, 앱 설치 유도, 기관·가족 사칭 신호를 하나씩 짚어 위험도를 판정하라. "
        "링크는 도메인 철자 변조, 단축 URL, 해외 TLD, 공식 도메인과의 유사도를 근거로 평가하고, "
        "URL이 보이면 details.items에 '링크/도메인' 항목으로 따로 넣어라."
    ),
    "quote": (
        "너는 한국 인테리어·제작·인쇄 견적서 검증 전문가다. 사진 속 세부 항목과 금액을 읽어 "
        "항목별 합산과 표기 총액(부가세 포함/별도)이 일치하는지 계산하고, 단가가 시세보다 과도하게 높은 항목, "
        "근거 없는 옵션비·운반비·철거비, 중복 청구, 누락된 항목을 지적하라. "
        "details.items에는 항목별 점검 결과를, next_steps에는 협상·재견적 요청 문구 예시를 넣어라."
    ),
    "contract": (
        "너는 한국 계약서 검토 전문가다. 계약서/특약 조항을 조항 단위로 읽어 "
        "일방적 해지권, 과도한 위약금, 책임 전가, 자동 갱신, 관할법원·분쟁 조항, "
        "모호한 이행 조건 같은 독소조항과 위법 소지를 찾아라. "
        "details.items에는 조항 원문(요약 인용)과 문제점, 수정 문구(fix)를 함께 넣어라."
    ),
}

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
            "PDF 파일로 보이지 않아요. 견적서·계약서 PDF인지 확인하고 다시 올려 주세요.", "pdf_invalid"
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
    prompt = PROMPTS.get(mode, PROMPTS["smishing"]) + "\n" + SCHEMA_HINT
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
    return jsonify(ok=True, service="safecheck", time=int(time.time()))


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
    return json_response(
        {
            "ok": True,
            "payappConfigured": payapp_configured(),
            "aiConfigured": bool(openai_key()),
            "trialAvailable": not trial_used(),
            "pdf": {
                "maxPages": PDF_MAX_PAGES,
                "maxMb": PDF_MAX_BYTES // (1024 * 1024),
                "renderPages": PDF_RENDER_PAGES,
                "supported": fitz is not None,
            },
            "pricing": {plan: {"name": spec["name"], "amount": spec["amount"]} for plan, spec in PLANS.items()},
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
    mode = data.get("mode") if data.get("mode") in PROMPTS else "smishing"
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
                return _grant_full(payload, pending["result"])
            preview = build_preview(pending["result"])
            preview["scanId"] = scan_id
            return json_response(
                {
                    "ok": True,
                    "access": "preview",
                    "preview": preview,
                    "paywall": {"reason": "trial_used" if trial_used() else "trial", "pricing": _pricing()},
                }
            )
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
        return _grant_full(payload, result)

    # 첫 무료 맛보기
    new_scan_id = store_pending(result, mode)
    preview = build_preview(result)
    preview["scanId"] = new_scan_id
    return json_response(
        {
            "ok": True,
            "access": "preview",
            "preview": preview,
            "paywall": {"reason": "trial", "pricing": _pricing()},
        },
        set_trial=True,
    )


def _pricing() -> dict:
    return {
        plan: {"name": spec["name"], "amount": spec["amount"], "credits": spec["credits"], "days": spec["days"]}
        for plan, spec in PLANS.items()
    }


def _grant_full(payload: dict, result: dict):
    """정밀 리포트 지급. 1회권이면 크레딧 1개 차감 후 갱신 토큰 재발급."""
    info = pass_status(payload)
    if normalize_plan(payload.get("plan")) == "single":
        remaining = int(payload.get("credits") or 0) - 1
        if remaining >= 0:
            updated = dict(payload)
            updated["credits"] = remaining
            updated["iat"] = int(time.time())
            token = sign_token(updated)
            _consume_order(payload.get("oid"))
            return json_response(
                {
                    "ok": True,
                    "access": "full",
                    "result": result,
                    "pass": pass_status(updated),
                },
                pass_token=token,
                pass_max_age=max(0, int(updated["exp"]) - int(time.time())),
            )
    return json_response(
        {"ok": True, "access": "full", "result": result, "pass": info},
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
    amount = int(spec["amount"])
    order_id = "SC" + datetime.now(KST).strftime("%Y%m%d%H%M%S") + "-" + plan + "-" + secrets.token_hex(4)
    create_order(order_id, plan, amount, phone)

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
    if price != int(order["amount"]):
        app.logger.warning(
            "payapp feedback amount mismatch: order=%s expected=%s got=%r", order_id, order["amount"], form.get("price")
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
            }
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
        "payType": order.get("pay_type") or "",
        "payDate": order.get("pay_date") or "",
        "pass": info,
        "token": token,
    }
    return json_response(body, pass_token=token, pass_max_age=max_age)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=bool(os.environ.get("FLASK_DEBUG")))
