"""세이프체크 (SafeCheck) — 유료 판독 서버.

구조 요약
- 무료 맛보기 1회: 위험도/점수 + 2줄 요약만 공개 (HMAC 서명 쿠키로 1회 제한)
- 유료 열람: 3,900원 1회 정밀 리포트 / 4,900원 30일 무제한 패스
- 패스는 HMAC 서명 토큰(쿠키 + X-Pass-Token)으로 발급되어 Render가 재시작해도 유지된다.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

import requests
from flask import Flask, jsonify, make_response, request, send_from_directory

app = Flask(__name__, static_folder="public")
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024  # 12MB

DEFAULT_SIGNING_SEED = "safecheck-local-dev-signing-seed"

PASS_COOKIE = "sc_pass"
TRIAL_COOKIE = "sc_trial"
TRIAL_TTL = 60 * 60 * 24 * 365  # 무료 맛보기 기록 보존 1년
PASS_HEADER = "X-Pass-Token"

PLANS = {
    "single": {
        "plan": "single",
        "name": "1회 정밀 판독 리포트",
        "amount": 3900,
        "days": 0,
        "credits": 1,
        "credit_valid_days": 30,
    },
    "monthly": {
        "plan": "monthly",
        "name": "가족 안심 패스 (30일)",
        "amount": 4900,
        "days": 30,
        "credits": None,
    },
}


# ---------------------------------------------------------------- 환경변수
def openai_key():
    return os.environ.get("OPENAI_API_KEY", "")


def toss_secret_key():
    return os.environ.get("TOSS_SECRET_KEY", "")


def toss_client_key():
    return os.environ.get("TOSS_CLIENT_KEY", "")


# ---------------------------------------------------------------- 서명 토큰
def signing_secret():
    """PASS_SIGNING_SECRET 우선, 없으면 TOSS_SECRET_KEY → APP_SECRET 순으로 결정적 대체."""
    seed = (
        os.environ.get("PASS_SIGNING_SECRET")
        or os.environ.get("TOSS_SECRET_KEY")
        or os.environ.get("APP_SECRET")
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


def pass_payload(plan: str, credits=None) -> dict:
    now = int(time.time())
    spec = PLANS[plan]
    if plan == "monthly":
        exp = now + spec["days"] * 86400
        credit_value = None
    else:
        exp = now + spec["credit_valid_days"] * 86400
        credit_value = spec["credits"] if credits is None else int(credits)
    return {
        "v": 1,
        "typ": "pass",
        "plan": plan,
        "credits": credit_value,
        "iat": now,
        "exp": exp,
        "jti": secrets.token_hex(8),
    }


def trial_payload() -> dict:
    now = int(time.time())
    return {"v": 1, "typ": "trial", "iat": now, "exp": now + TRIAL_TTL, "jti": secrets.token_hex(8)}


def pass_status(payload):
    if not payload or payload.get("typ") != "pass":
        return {"active": False, "plan": None, "credits": None, "expiresAt": None, "daysLeft": 0}
    plan = payload.get("plan")
    credits = payload.get("credits")
    exp = int(payload.get("exp", 0))
    if plan == "single":
        active = int(credits or 0) > 0
    else:
        active = exp > int(time.time())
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

# 같은 주문 재확인(새로고침) 시 중복 승인 요청을 막기 위한 기록
_PAYMENTS: dict = {}
_PAYMENT_LOCK = threading.Lock()
PAYMENT_TTL = 60 * 60 * 24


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


def cached_payment(order_id):
    if not order_id:
        return None
    with _PAYMENT_LOCK:
        value = _PAYMENTS.get(order_id)
        if value and time.time() - value["ts"] > PAYMENT_TTL:
            _PAYMENTS.pop(order_id, None)
            return None
    return value


def remember_payment(order_id, record):
    if not order_id:
        return
    with _PAYMENT_LOCK:
        _PAYMENTS[order_id] = dict(record, ts=time.time())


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

MAX_TOKENS = 1600


def build_content(mode: str, text: str, image_b64: str):
    prompt = PROMPTS.get(mode, PROMPTS["smishing"]) + "\n" + SCHEMA_HINT
    if text:
        prompt += f"\n\n[입력 텍스트]\n{text}"
    content = [{"type": "text", "text": prompt}]
    if image_b64:
        if not image_b64.startswith("data:"):
            image_b64 = "data:image/jpeg;base64," + image_b64
        content.append({"type": "image_url", "image_url": {"url": image_b64}})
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


def run_analysis(mode: str, text: str, image_b64: str):
    """(result, None) 또는 (None, (message, status))"""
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
                "messages": [{"role": "user", "content": build_content(mode, text, image_b64)}],
                "max_tokens": MAX_TOKENS,
                "temperature": 0.2,
            },
            timeout=45,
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


@app.get("/")
def index():
    return serve_index()


@app.get("/payment/success")
def payment_success():
    # 토스 결제창이 successUrl로 돌려보낸다. 쿼리(paymentKey/orderId/amount)는 프론트에서 읽는다.
    return serve_index()


@app.get("/payment/fail")
def payment_fail():
    return serve_index()


@app.get("/api/health")
def health():
    return jsonify(ok=True, service="safecheck", time=int(time.time()))


@app.get("/api/config")
def config():
    client_key = toss_client_key()
    secret_key = toss_secret_key()
    return json_response(
        {
            "ok": True,
            "tossClientKey": client_key,
            "tossConfigured": bool(client_key and secret_key),
            "aiConfigured": bool(openai_key()),
            "trialAvailable": not trial_used(),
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
    """사진(base64)·텍스트를 판독. 무료 1회는 요약만, 패스 보유 시 정밀 리포트 전체."""
    data = request.get_json(silent=True) or {}
    mode = data.get("mode") if data.get("mode") in PROMPTS else "smishing"
    text = (data.get("text") or "").strip()
    image_b64 = data.get("image") or ""
    scan_id = data.get("scanId") or ""

    if not text and not image_b64 and not scan_id:
        return json_response({"ok": False, "code": "empty_input", "error": "사진을 올리거나 내용을 입력해 주세요."}, 400)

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

    result, error = run_analysis(mode, text, image_b64)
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
    if payload.get("plan") == "single":
        remaining = int(payload.get("credits") or 0) - 1
        if remaining >= 0:
            updated = dict(payload)
            updated["credits"] = remaining
            updated["iat"] = int(time.time())
            token = sign_token(updated)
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


def _plan_from_order(order_id: str, amount: int):
    for plan, spec in PLANS.items():
        if int(amount) == spec["amount"]:
            if order_id:
                lower = order_id.lower()
                other = [p for p in PLANS if p != plan]
                if any(p in lower for p in other):
                    return None
            return plan
    return None


def fetch_payment_by_order(order_id: str, basic_auth: str):
    """토스에 주문 상태를 직접 조회 (중복 승인·재시작 대비)."""
    try:
        r = requests.get(
            f"https://api.tosspayments.com/v1/payments/orders/{order_id}",
            headers={"Authorization": f"Basic {basic_auth}"},
            timeout=20,
        )
    except requests.RequestException:
        return None
    if r.status_code != 200:
        return None
    try:
        data = r.json()
    except ValueError:
        return None
    if data.get("orderId") and str(data.get("orderId")) != str(order_id):
        return None
    return data


@app.post("/api/payments/confirm")
def confirm_payment():
    """토스페이먼츠 결제 최종 승인 → 서명된 패스 토큰 발급."""
    data = request.get_json(silent=True) or {}
    payment_key = data.get("paymentKey")
    order_id = data.get("orderId")
    amount = data.get("amount")
    scan_id = data.get("scanId") or ""

    if not payment_key or not order_id or amount in (None, ""):
        return json_response({"ok": False, "error": "결제 정보(paymentKey, orderId, amount)가 없습니다."}, 400)

    try:
        amount_int = int(amount)
    except (TypeError, ValueError):
        return json_response({"ok": False, "error": "결제 금액 형식이 올바르지 않습니다."}, 400)

    plan = _plan_from_order(str(order_id), amount_int)
    if not plan:
        return json_response({"ok": False, "error": "결제 금액이 상품 가격과 일치하지 않습니다."}, 400)

    # 같은 주문을 새로고침 등으로 다시 확인한 경우: 저장된 결과를 그대로 돌려준다.
    cached = cached_payment(str(order_id))
    if cached:
        return json_response(
            {"ok": True, "plan": cached["plan"], "pass": cached["pass"], "token": cached["token"],
             "unlocked": cached.get("unlocked"), "duplicate": True},
            pass_token=cached["token"],
            pass_max_age=cached["maxAge"],
        )

    if not toss_secret_key():
        return json_response(
            {"ok": False, "error": "TOSS_SECRET_KEY 환경변수가 설정되지 않았습니다. PG 승인 대기 중입니다."}, 500
        )

    basic = base64.b64encode(f"{toss_secret_key()}:".encode("utf-8")).decode("ascii")
    try:
        r = requests.post(
            "https://api.tosspayments.com/v1/payments/confirm",
            headers={"Authorization": f"Basic {basic}", "Content-Type": "application/json"},
            json={"paymentKey": payment_key, "orderId": order_id, "amount": amount_int},
            timeout=20,
        )
    except requests.RequestException as exc:
        return json_response({"ok": False, "error": f"결제 승인 요청 실패: {exc}"}, 502)

    try:
        payment = r.json()
    except ValueError:
        payment = {}

    if r.status_code != 200:
        # 이미 승인된 주문(새로고침·재전송)이면 토스에 실제 상태를 확인해 패스를 발급한다.
        if payment.get("code") in ("ALREADY_PROCESSED_PAYMENT", "INVALID_PAYMENT_STATE"):
            fetched = fetch_payment_by_order(str(order_id), basic)
            if fetched:
                payment = fetched
            else:
                return json_response(
                    {"ok": False, "error": "이미 처리된 결제입니다. 이용권 상태를 확인해 주세요."}, 409
                )
        else:
            return json_response(
                {"ok": False, "error": payment.get("message") or "결제 승인에 실패했습니다.", "code": payment.get("code")},
                r.status_code if r.status_code >= 400 else 502,
            )

    try:
        paid_amount = int(payment.get("totalAmount", -1))
    except (TypeError, ValueError):
        paid_amount = -1
    if payment.get("status") not in ("DONE", "DONE_APPROVED") or paid_amount != amount_int:
        return json_response({"ok": False, "error": "결제 승인 상태를 확인할 수 없습니다."}, 502)

    # 1회권 + 대기 중인 스캔이 있으면 즉시 열람 결과까지 함께 지급
    unlocked = None
    credits = None
    if plan == "single":
        pending = take_pending(scan_id) if scan_id else None
        if pending:
            unlocked = pending["result"]
            credits = 0
        else:
            credits = 1

    payload = pass_payload(plan, credits=credits)
    token = sign_token(payload)
    max_age = max(0, int(payload["exp"]) - int(time.time()))
    info = pass_status(payload)
    remember_payment(
        str(order_id),
        {"plan": plan, "pass": info, "token": token, "maxAge": max_age, "unlocked": unlocked},
    )

    body = {
        "ok": True,
        "plan": plan,
        "planName": PLANS[plan]["name"],
        "amount": amount_int,
        "pass": info,
        "token": token,
        "payment": {
            "orderId": payment.get("orderId"),
            "method": payment.get("method"),
            "approvedAt": payment.get("approvedAt"),
            "receiptUrl": (payment.get("receipt") or {}).get("url") if isinstance(payment.get("receipt"), dict) else None,
        },
        "unlocked": unlocked,
    }
    return json_response(body, pass_token=token, pass_max_age=max_age)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=bool(os.environ.get("FLASK_DEBUG")))
