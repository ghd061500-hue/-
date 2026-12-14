"""세이프체크 결제·잠금 구조 로컬 테스트.

실행: pytest -q  또는  python3 -m unittest discover -s tests -v
OpenAI / 토스페이먼츠 호출은 모두 가짜 응답으로 대체한다.
"""

import base64
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as safecheck  # noqa: E402


AI_RESULT = {
    "level": "danger",
    "score": 88,
    "summary": "등기소를 사칭한 문자입니다.\n링크는 가짜 도메인이라 접속하면 악성앱이 설치됩니다.",
    "reasons": ["발신번호가 기관 번호와 무관", "도메인 철자 변조", "앱 설치 유도"],
    "action": "링크를 누르지 말고 문자를 삭제하세요.",
    "details": {
        "verdict_line": "스미싱 가능성 매우 높음",
        "items": [
            {"title": "링크 도메인", "detail": "gove-kr.xyz 는 정부 도메인이 아닙니다.", "severity": "high", "fix": "접속하지 말고 삭제"},
            {"title": "발신자", "detail": "070 번호로 발송됨", "severity": "medium", "fix": "차단"},
        ],
        "next_steps": ["문자 삭제", "118 또는 경찰청 신고"],
    },
}


class FakeResp:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = json.dumps(self._payload, ensure_ascii=False)

    def json(self):
        return self._payload


def make_post(toss_status=200, toss_error=None, calls=None):
    def fake_post(url, headers=None, json=None, timeout=None, **kwargs):
        if calls is not None:
            calls.append(url)
        if "openai.com" in url:
            return FakeResp(200, {"choices": [{"message": {"content": json_module.dumps(AI_RESULT, ensure_ascii=False)}}]})
        if "tosspayments.com/v1/payments/confirm" in url:
            if toss_status != 200:
                return FakeResp(toss_status, toss_error or {"code": "REJECT_CARD_PAYMENT", "message": "카드사 승인 거절"})
            return FakeResp(
                200,
                {
                    "status": "DONE",
                    "totalAmount": (json or {}).get("amount"),
                    "orderId": (json or {}).get("orderId"),
                    "method": "카드",
                    "approvedAt": "2026-12-15T00:00:00+09:00",
                    "receipt": {"url": "https://dashboard.tosspayments.com/receipt/test"},
                },
            )
        raise AssertionError("예상하지 못한 외부 호출: " + url)

    return fake_post


json_module = json


class SafeCheckTestCase(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "sk-test",
                "TOSS_CLIENT_KEY": "test_ck_demo",
                "TOSS_SECRET_KEY": "test_sk_demo",
                "PASS_SIGNING_SECRET": "unit-test-signing-secret",
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)

        safecheck._PENDING.clear()
        safecheck._PAYMENTS.clear()
        safecheck.PLANS["single"]["amount"] = 3900
        safecheck.PLANS["monthly"]["amount"] = 4900

        self.calls = []
        self.patcher = mock.patch.object(safecheck.requests, "post", side_effect=make_post(calls=self.calls))
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

        self.client = safecheck.app.test_client()

    # ------------------------------------------------------------ helpers
    def analyze(self, client=None, **payload):
        client = client or self.client
        body = {"mode": "smishing", "text": "등기소 문자입니다 http://gove-kr.xyz"}
        body.update(payload)
        return client.post("/api/analyze", json=body)

    def confirm(self, client=None, plan="single", amount=None, scan_id=None, order_id=None):
        client = client or self.client
        amount = amount if amount is not None else safecheck.PLANS[plan]["amount"]
        order_id = order_id or f"SC-{plan}-1734200000-ab12cd"
        body = {"paymentKey": "pk_test", "orderId": order_id, "amount": amount}
        if scan_id:
            body["scanId"] = scan_id
        return client.post("/api/payments/confirm", json=body)

    # ------------------------------------------------------------ tests
    def test_config_reports_toss_keys(self):
        r = self.client.get("/api/config")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["tossConfigured"])
        self.assertEqual(data["tossClientKey"], "test_ck_demo")
        self.assertTrue(data["trialAvailable"])
        self.assertFalse(data["pass"]["active"])

    def test_config_without_keys_is_not_configured(self):
        with mock.patch.dict(os.environ, {"TOSS_CLIENT_KEY": "", "TOSS_SECRET_KEY": ""}):
            data = self.client.get("/api/config").get_json()
        self.assertFalse(data["tossConfigured"])
        self.assertEqual(data["tossClientKey"], "")

    def test_free_trial_preview_then_paywall(self):
        r = self.analyze()
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["access"], "preview")
        self.assertNotIn("result", data)
        preview = data["preview"]
        self.assertEqual(preview["level"], "danger")
        self.assertEqual(preview["score"], 88)
        self.assertTrue(preview["scanId"])
        self.assertNotIn("reasons", preview)
        self.assertNotIn("action", preview)
        self.assertNotIn("details", preview)
        # 요약은 2줄 이내
        self.assertNotIn("\n", preview["summary"])
        self.assertIn("sc_trial", r.headers.get("Set-Cookie", ""))

        # 두 번째 시도: AI 호출 없이 결제 안내
        ai_calls_before = len([u for u in self.calls if "openai" in u])
        r2 = self.analyze()
        self.assertEqual(r2.status_code, 402)
        self.assertEqual(r2.get_json()["code"], "payment_required")
        ai_calls_after = len([u for u in self.calls if "openai" in u])
        self.assertEqual(ai_calls_before, ai_calls_after)

    def test_single_payment_unlocks_pending_scan(self):
        preview = self.analyze().get_json()["preview"]
        r = self.confirm(plan="single", scan_id=preview["scanId"])
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["ok"])
        self.assertIn("unlocked", data)
        self.assertTrue(data["unlocked"])
        self.assertEqual(data["unlocked"]["details"]["items"][0]["title"], "링크 도메인")
        self.assertEqual(data["pass"]["plan"], "single")
        self.assertEqual(data["pass"]["credits"], 0)
        self.assertIn("sc_pass", r.headers.get("Set-Cookie", ""))

        # 크레딧을 이미 사용했으므로 다시 요청하면 결제 안내
        r2 = self.analyze(passToken=data["token"])
        self.assertEqual(r2.status_code, 402)

    def test_single_credit_flow(self):
        r = self.confirm(plan="single")
        data = r.get_json()
        self.assertEqual(data["pass"]["credits"], 1)

        full = self.analyze(passToken=data["token"])
        self.assertEqual(full.status_code, 200)
        body = full.get_json()
        self.assertEqual(body["access"], "full")
        self.assertEqual(body["result"]["score"], 88)
        self.assertEqual(body["pass"]["credits"], 0)
        # 갱신 토큰(크레딧 0)은 쿠키로 재발급된다
        self.assertIn("sc_pass=", full.headers.get("Set-Cookie", ""))

        # 0 크레딧 토큰으로는 정밀 리포트가 열리지 않는다(무료 맛보기만 남아 있음)
        again = self.analyze()
        self.assertEqual(again.status_code, 200)
        self.assertEqual(again.get_json()["access"], "preview")

    def test_monthly_pass_is_unlimited(self):
        data = self.confirm(plan="monthly").get_json()
        self.assertEqual(data["pass"]["plan"], "monthly")
        self.assertGreaterEqual(data["pass"]["daysLeft"], 29)

        for _ in range(3):
            r = self.analyze(passToken=data["token"])
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.get_json()["access"], "full")

    def test_pending_scan_reuse_after_payment_without_scan_id(self):
        data = self.confirm(plan="single").get_json()
        preview = self.analyze(passToken=data["token"]).get_json()
        self.assertEqual(preview["access"], "full")

    def test_amount_mismatch_is_rejected(self):
        r = self.confirm(plan="single", amount=100)
        self.assertEqual(r.status_code, 400)
        self.assertFalse(r.get_json()["ok"])
        self.assertEqual([u for u in self.calls if "tosspayments" in u], [])

    def test_order_plan_mismatch_is_rejected(self):
        r = self.confirm(plan="single", amount=3900, order_id="SC-monthly-1734200000-ab12cd")
        self.assertEqual(r.status_code, 400)

    def test_toss_rejection_is_passed_through(self):
        with mock.patch.object(
            safecheck.requests, "post", side_effect=make_post(toss_status=400, toss_error={"code": "REJECT_CARD_PAYMENT", "message": "카드사 승인 거절"})
        ):
            r = self.confirm(plan="single")
        self.assertEqual(r.status_code, 400)
        self.assertFalse(r.get_json()["ok"])
        self.assertIn("카드사", r.get_json()["error"])

    def test_duplicate_confirm_is_idempotent(self):
        first = self.confirm(plan="monthly").get_json()
        second = self.confirm(plan="monthly").get_json()
        self.assertTrue(second["duplicate"])
        self.assertEqual(second["token"], first["token"])
        self.assertEqual(len([u for u in self.calls if "tosspayments" in u]), 1)

    def test_forged_pass_token_is_not_accepted(self):
        forged = base64.urlsafe_b64encode(json.dumps({"typ": "pass", "plan": "monthly", "exp": 9999999999}).encode()).decode().rstrip("=")
        r = self.analyze(passToken=forged + ".deadbeef")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["access"], "preview")

    def test_token_signed_with_other_secret_is_rejected(self):
        payload = safecheck.pass_payload("monthly")
        good = safecheck.sign_token(payload)
        with mock.patch.dict(os.environ, {"PASS_SIGNING_SECRET": "attacker-secret"}):
            self.assertIsNone(safecheck.verify_token(good))

    def test_missing_openai_key(self):
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            r = self.analyze()
        self.assertEqual(r.status_code, 500)
        self.assertFalse(r.get_json()["ok"])

    def test_payment_success_route_serves_app(self):
        r = self.client.get("/payment/success?paymentKey=pk&orderId=SC-single-1&amount=3900")
        self.assertEqual(r.status_code, 200)
        self.assertIn("세이프체크", r.get_data(as_text=True))

    def test_footer_business_info_present(self):
        html = self.client.get("/").get_data(as_text=True)
        for token in ["네이키드진", "155-23-01782", "홍여진", "서울 광진구 아차산로40길 40 202호", "010-2063-1314", "h_yz1314@naver.com", "재발급 신청 중"]:
            self.assertIn(token, html)

    def test_health(self):
        self.assertTrue(self.client.get("/api/health").get_json()["ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
