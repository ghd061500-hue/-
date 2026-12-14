import base64
import json
import os
import requests
from flask import Flask, jsonify, request, send_from_directory

app = Flask(__name__, static_folder="public")

OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
TOSS_SECRET_KEY = os.environ.get("TOSS_SECRET_KEY", "")

@app.get("/")
def index():
    return send_from_directory("public", "index.html")

@app.post("/api/analyze")
def analyze():
    """사진(base64) 또는 텍스트를 Vision AI로 정밀 판독"""
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "smishing")  # smishing | quote | contract
    text = (data.get("text") or "").strip()
    image_b64 = data.get("image") or ""

    if not OPENAI_API_KEY:
        return jsonify(ok=False, error="OPENAI_API_KEY 환경변수가 설정되지 않았습니다."), 500

    prompts = {
        "smishing": "이 문자/이미지에서 발신자, 링크 도메인, 스미싱·보이스피싱 위험 신호를 분석해 JSON(level: danger|warn|safe, score: 0~100, summary, reasons: [], action)으로 답하라.",
        "quote": "이 견적서에서 세부 항목 금액 합산과 표기 총액의 일치 여부, 바가지·과다 청구 의심 항목을 분석해 JSON(level: danger|warn|safe, score: 0~100, summary, reasons: [], action)으로 답하라.",
        "contract": "이 계약서/특약에서 일방적 불이익·독소조항·위법 소지를 분석해 JSON(level: danger|warn|safe, score: 0~100, summary, reasons: [], action)으로 답하라.",
    }

    content = [{"type": "text", "text": prompts.get(mode, prompts["smishing"]) + (f"\n\n입력 텍스트:\n{text}" if text else "")}]
    if image_b64:
        if not image_b64.startswith("data:"):
            image_b64 = "data:image/jpeg;base64," + image_b64
        content.append({"type": "image_url", "image_url": {"url": image_b64}})

    r = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={"Authorization": f"Bearer {OPENAI_API_KEY}", "Content-Type": "application/json"},
        json={
            "model": "gpt-4o-mini",
            "response_format": {"type": "json_object"},
            "messages": [{"role": "user", "content": content}],
            "max_tokens": 700,
        },
        timeout=25,
    )
    if r.status_code != 200:
        return jsonify(ok=False, error=r.text), 502

    result = json.loads(r.json()["choices"][0]["message"]["content"])
    return jsonify(ok=True, result=result)

@app.post("/api/payments/confirm")
def confirm_payment():
    """토스페이먼츠 결제 최종 승인"""
    data = request.get_json(silent=True) or {}
    payment_key = data.get("paymentKey")
    order_id = data.get("orderId")
    amount = data.get("amount")

    if not TOSS_SECRET_KEY:
        return jsonify(ok=False, error="TOSS_SECRET_KEY 환경변수가 설정되지 않았습니다."), 500

    token = base64.b64encode(f"{TOSS_SECRET_KEY}:".encode()).decode()
    r = requests.post(
        "https://api.tosspayments.com/v1/payments/confirm",
        headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"},
        json={"paymentKey": payment_key, "orderId": order_id, "amount": amount},
        timeout=15,
    )
    return (jsonify(r.json()), r.status_code)
