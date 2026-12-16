"""세이프체크 결제(페이앱)·잠금 구조 로컬 테스트.

실행: python3 -m pytest -q   또는   python3 -m unittest discover -s tests -v
OpenAI / 페이앱 호출은 모두 가짜 응답으로 대체한다.
"""

import base64
import hashlib
import io
import json as jsonlib
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as safecheck  # noqa: E402

PAYAPP_USERID = "nakedjean"
PAYAPP_LINKKEY = "test-link-key"
PAYAPP_LINKVAL = "test-link-val"
PAYAPP_REQUESTKEY = "test-request-key"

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

PAYAPP_OK = "state=1&errorMessage=&mul_no=2000123&payurl=https%3A%2F%2Fpayapp.kr%2Fpay%2Fabc123"


class FakeResp:
    def __init__(self, status_code=200, text="", payload=None):
        self.status_code = status_code
        self.text = text
        self._payload = payload

    def json(self):
        if self._payload is not None:
            return self._payload
        return jsonlib.loads(self.text)


def make_post(payapp_responses=None, openai_payload=None):
    """OpenAI·페이앱 응답을 흉내내는 requests.post 대역."""
    responses = list(payapp_responses or [PAYAPP_OK])
    state = {"payapp_calls": [], "openai_calls": []}

    def fake_post(url, headers=None, json=None, data=None, timeout=None, **kwargs):
        if "openai.com" in url:
            state["openai_calls"].append(jsonlib.loads(jsonlib.dumps(json, ensure_ascii=False)))
            content = jsonlib.dumps(openai_payload or AI_RESULT, ensure_ascii=False)
            return FakeResp(200, payload={"choices": [{"message": {"content": content}}]})
        if "api.payapp.kr" in url:
            state["payapp_calls"].append(dict(data or {}))
            text = responses.pop(0) if len(responses) > 1 else responses[0]
            return FakeResp(200, text=text)
        raise AssertionError("예상하지 못한 외부 호출: " + url)

    return fake_post, state


class SafeCheckHelpers:
    """테스트 공통 준비(환경변수·가짜 HTTP·클라이언트)와 헬퍼. 테스트 케이스가 아니다."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="safecheck-test-")
        self.db_file = os.path.join(self.tmpdir, "payapp.db")
        self.env = mock.patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "sk-test",
                "PAYAPP_USERID": PAYAPP_USERID,
                "PAYAPP_LINKKEY": PAYAPP_LINKKEY,
                "PAYAPP_LINKVAL": PAYAPP_LINKVAL,
                "PAYAPP_REQUESTKEY": PAYAPP_REQUESTKEY,
                "PASS_SIGNING_SECRET": "unit-test-signing-secret",
                "SAFECHECK_DB": self.db_file,
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(shutil.rmtree, self.tmpdir, True)

        safecheck._PENDING.clear()

        self.fake_post, self.payapp = make_post()
        self.patcher = mock.patch.object(safecheck.requests, "post", side_effect=self.fake_post)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

        self.client = safecheck.app.test_client()

    # ------------------------------------------------------------ helpers
    def use_payapp(self, *responses):
        fake_post, state = make_post(list(responses))
        patcher = mock.patch.object(safecheck.requests, "post", side_effect=fake_post)
        patcher.start()
        self.addCleanup(patcher.stop)
        return state

    def analyze(self, client=None, **payload):
        client = client or self.client
        body = {"mode": "smishing", "text": "등기소 문자입니다 http://gove-kr.xyz"}
        body.update(payload)
        return client.post("/api/analyze", json=body)

    def request_pay(self, plan="single", phone="010-1234-5678"):
        return self.client.post("/api/payapp/request", json={"plan": plan, "phone": phone})

    def feedback(self, order_id, pay_state="4", price=None, **extra):
        order = safecheck.get_order(order_id) or {}
        amount = price if price is not None else int(order.get("amount") or 0)
        form = {
            "userid": PAYAPP_USERID,
            "linkkey": PAYAPP_LINKKEY,
            "linkval": PAYAPP_LINKVAL,
            "mul_no": "2000123",
            "goodname": "세이프체크 1회 정밀 판독",
            "price": str(amount),
            "recvphone": "01012345678",
            "pay_state": pay_state,
            "pay_type": "카드",
            "pay_date": "2026-12-15 01:00:00",
            "var1": order_id,
            "var2": order.get("plan") or "single",
        }
        form.update(extra)
        return self.client.post("/api/payapp/feedback", data=form)

    def pay_and_complete(self, plan="pass30", price=None):
        """결제 요청 → 페이앱 승인 feedback → 상태 확인까지 한 번에."""
        order_id = self.request_pay(plan).get_json()["orderId"]
        amount = price if price is not None else safecheck.get_order(order_id)["amount"]
        fb = self.feedback(order_id, price=amount)
        self.assertEqual(fb.get_data(as_text=True), "SUCCESS")
        return order_id, self.client.get("/api/payapp/status?order_id=" + order_id)

    # ------------------------------------------------------------ 설정
class SafeCheckTestCase(SafeCheckHelpers, unittest.TestCase):
    """결제(페이앱)·잠금 구조·화면·SEO 테스트."""

    def test_config_reports_payapp(self):
        data = self.client.get("/api/config").get_json()
        self.assertTrue(data["payappConfigured"])
        self.assertTrue(data["trialAvailable"])
        self.assertFalse(data["pass"]["active"])
        self.assertEqual(data["pricing"]["single"]["amount"], 1900)
        self.assertEqual(data["pricing"]["single"]["welcomeAmount"], 1000)
        self.assertEqual(data["pricing"]["pass30"]["amount"], 6900)
        self.assertTrue(data["firstPurchaseEligible"])
        self.assertEqual(data["singlePrice"], 1000)

    def test_config_without_payapp_keys_is_not_configured(self):
        with mock.patch.dict(os.environ, {"PAYAPP_LINKKEY": "", "PAYAPP_REQUESTKEY": ""}):
            data = self.client.get("/api/config").get_json()
        self.assertFalse(data["payappConfigured"])

    # ------------------------------------------------------------ 결제 요청
    def test_payapp_request_creates_order_and_returns_payurl(self):
        r = self.request_pay("single")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["ok"])
        self.assertTrue(data["payUrl"].startswith("https://payapp.kr/pay/"))
        order_id = data["orderId"]

        sent = self.payapp["payapp_calls"][-1]
        self.assertEqual(sent["cmd"], "payrequest")
        self.assertEqual(sent["userid"], PAYAPP_USERID)
        self.assertEqual(sent["goodname"], "세이프체크 1회 정밀 판독")
        self.assertEqual(sent["price"], "1000")  # 첫 구매 특가
        self.assertEqual(sent["recvphone"], "01012345678")
        self.assertEqual(sent["var1"], order_id)
        self.assertEqual(sent["var2"], "single")
        self.assertEqual(sent["smsuse"], "n")
        self.assertEqual(sent["checkretry"], "y")
        self.assertEqual(sent["skip_cstpage"], "y")
        self.assertTrue(sent["feedbackurl"].endswith("/api/payapp/feedback"))
        self.assertIn("?payapp_order=" + order_id, sent["returnurl"])
        self.assertEqual(
            sent["hash"],
            hashlib.sha256((PAYAPP_USERID + sent["requestdate"] + PAYAPP_REQUESTKEY).encode()).hexdigest(),
        )

        order = safecheck.get_order(order_id)
        self.assertEqual(order["status"], "pending")
        self.assertEqual(order["amount"], 1000)
        self.assertEqual(order["mul_no"], "2000123")

    def test_payapp_request_pass30_uses_6900(self):
        r = self.request_pay("pass30")
        self.assertEqual(r.status_code, 200)
        sent = self.payapp["payapp_calls"][-1]
        self.assertEqual(sent["price"], "6900")
        self.assertEqual(sent["goodname"], "세이프체크 30일 무제한 패스")
        self.assertEqual(r.get_json()["plan"], "pass30")

    def test_payapp_request_rejects_bad_plan_and_phone(self):
        self.assertEqual(self.request_pay("monthly").status_code, 400)
        self.assertEqual(self.request_pay("bundle").status_code, 400)
        self.assertEqual(self.request_pay("single", phone="").status_code, 400)
        self.assertEqual(self.request_pay("single", phone="1234").status_code, 400)
        self.assertEqual(self.payapp["payapp_calls"], [])

    def test_payapp_request_normalizes_country_code_phone(self):
        r = self.request_pay("single", phone="+82 10-1234-5678")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.payapp["payapp_calls"][-1]["recvphone"], "01012345678")

    def test_payapp_request_requires_configuration(self):
        with mock.patch.dict(os.environ, {"PAYAPP_LINKVAL": ""}):
            r = self.request_pay("single")
        self.assertEqual(r.status_code, 503)
        self.assertFalse(r.get_json()["ok"])

    def test_payapp_request_failure_marks_order_and_returns_502(self):
        self.use_payapp("state=0&errorMessage=인증 오류&errorCode=70010")
        # 첫 요청이 해시 관련 오류면 해시 없이 한 번 재시도한다 → 두 번째도 실패
        self.use_payapp("state=0&errorMessage=인증 오류&errorCode=70010", "state=0&errorMessage=사용할 수 없는 계정입니다")
        r = self.request_pay("single")
        self.assertEqual(r.status_code, 502)
        body = r.get_json()
        self.assertFalse(body["ok"])
        self.assertIn("계정", body["error"])
        self.assertEqual(safecheck.get_order(body["orderId"])["status"], "request_failed")

    def test_payapp_request_retries_without_hash_when_rejected(self):
        state = self.use_payapp(
            "state=0&errorMessage=hash 검증 실패",
            PAYAPP_OK,
        )
        r = self.request_pay("single")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        self.assertEqual(len(state["payapp_calls"]), 2)
        self.assertIn("hash", state["payapp_calls"][0])
        self.assertNotIn("hash", state["payapp_calls"][1])
        self.assertNotIn("requestdate", state["payapp_calls"][1])

    # ------------------------------------------------------------ 웹노티(feedback)
    def test_feedback_paid_then_status_issues_pass_cookie(self):
        order_id = self.request_pay("pass30").get_json()["orderId"]
        fb = self.feedback(order_id)
        self.assertEqual(fb.status_code, 200)
        self.assertEqual(fb.get_data(as_text=True), "SUCCESS")

        order = safecheck.get_order(order_id)
        self.assertEqual(order["status"], "paid")
        self.assertEqual(order["pay_type"], "카드")
        self.assertEqual(order["pay_date"], "2026-12-15 01:00:00")

        r = self.client.get("/api/payapp/status?order_id=" + order_id)
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["paid"])
        self.assertEqual(data["plan"], "pass30")
        self.assertEqual(data["amount"], 6900)
        self.assertGreaterEqual(data["pass"]["daysLeft"], 29)
        self.assertIn("sc_pass", r.headers.get("Set-Cookie", ""))
        self.assertIn("HttpOnly", r.headers.get("Set-Cookie", ""))

        # 발급된 토큰으로 정밀 리포트 열람
        full = self.analyze(passToken=data["token"])
        self.assertEqual(full.status_code, 200)
        self.assertEqual(full.get_json()["access"], "full")

    def test_status_is_idempotent_for_same_order(self):
        order_id, first = self.pay_and_complete("pass30")
        second = self.client.get("/api/payapp/status?order_id=" + order_id)
        self.assertEqual(first.get_json()["token"], second.get_json()["token"])

    def test_feedback_rejects_wrong_hash(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        r = self.feedback(order_id, hash="deadbeef" * 8, responsedate="20261215010000")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_data(as_text=True), "FAIL")
        self.assertEqual(safecheck.get_order(order_id)["status"], "pending")

    def test_feedback_accepts_correct_hash(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        stamp = "20261215010000"
        digest = hashlib.sha256((PAYAPP_USERID + stamp + PAYAPP_REQUESTKEY).encode()).hexdigest()
        r = self.feedback(order_id, hash=digest.upper(), responsedate=stamp)
        self.assertEqual(r.get_data(as_text=True), "SUCCESS")
        self.assertEqual(safecheck.get_order(order_id)["status"], "paid")

    def test_feedback_rejects_wrong_linkkey_or_userid(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        r = self.client.post(
            "/api/payapp/feedback",
            data={
                "userid": PAYAPP_USERID,
                "linkkey": "wrong",
                "linkval": PAYAPP_LINKVAL,
                "price": "1000",
                "pay_state": "4",
                "var1": order_id,
            },
        )
        self.assertEqual(r.get_data(as_text=True), "FAIL")
        r2 = self.client.post(
            "/api/payapp/feedback",
            data={
                "userid": "attacker",
                "linkkey": PAYAPP_LINKKEY,
                "linkval": PAYAPP_LINKVAL,
                "price": "1000",
                "pay_state": "4",
                "var1": order_id,
            },
        )
        self.assertEqual(r2.get_data(as_text=True), "FAIL")
        self.assertEqual(safecheck.get_order(order_id)["status"], "pending")

    def test_feedback_rejects_amount_mismatch(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        r = self.feedback(order_id, price=100)
        self.assertEqual(r.get_data(as_text=True), "SUCCESS")
        order = safecheck.get_order(order_id)
        self.assertEqual(order["status"], "amount_mismatch")
        status = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()
        self.assertFalse(status["paid"])

    def test_feedback_unknown_order_is_acknowledged_without_effect(self):
        r = self.feedback("SC-does-not-exist")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_data(as_text=True), "SUCCESS")
        self.assertIsNone(safecheck.get_order("SC-does-not-exist"))

    def test_feedback_cancel_after_paid_blocks_status(self):
        order_id, paid = self.pay_and_complete("pass30")
        self.assertTrue(paid.get_json()["paid"])
        fb = self.feedback(order_id, pay_state="9")
        self.assertEqual(fb.get_data(as_text=True), "SUCCESS")
        self.assertEqual(safecheck.get_order(order_id)["status"], "canceled")
        status = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()
        self.assertFalse(status["paid"])
        self.assertEqual(status["status"], "canceled")

    def test_feedback_request_cancel_marks_request_canceled(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        self.feedback(order_id, pay_state="8")
        self.assertEqual(safecheck.get_order(order_id)["status"], "cancel_requested")

    def test_feedback_rejects_non_ascii_userid_without_error(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        r = self.client.post(
            "/api/payapp/feedback",
            data={"userid": "공격자", "linkkey": PAYAPP_LINKKEY, "linkval": PAYAPP_LINKVAL, "price": "3900", "pay_state": "4", "var1": order_id},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_data(as_text=True), "FAIL")
        self.assertEqual(safecheck.get_order(order_id)["status"], "pending")

    def test_feedback_rejected_when_payapp_not_configured(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        with mock.patch.dict(os.environ, {"PAYAPP_LINKKEY": ""}):
            r = self.feedback(order_id)
        self.assertEqual(r.get_data(as_text=True), "FAIL")

    def test_feedback_matches_order_by_mul_no_when_var_missing(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        r = self.client.post(
            "/api/payapp/feedback",
            data={
                "userid": PAYAPP_USERID,
                "linkkey": PAYAPP_LINKKEY,
                "linkval": PAYAPP_LINKVAL,
                "mul_no": "2000123",
                "price": "1000",
                "pay_state": "4",
            },
        )
        self.assertEqual(r.get_data(as_text=True), "SUCCESS")
        self.assertEqual(safecheck.get_order(order_id)["status"], "paid")

    # ------------------------------------------------------------ 상태 조회
    def test_status_pending_returns_paid_false(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        data = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()
        self.assertTrue(data["ok"])
        self.assertFalse(data["paid"])
        self.assertEqual(data["status"], "pending")

    def test_status_unknown_order_is_404(self):
        r = self.client.get("/api/payapp/status?order_id=SC-nope")
        self.assertEqual(r.status_code, 404)
        self.assertFalse(r.get_json()["ok"])

    def test_status_without_order_id_is_400(self):
        self.assertEqual(self.client.get("/api/payapp/status").status_code, 400)

    def test_single_plan_credit_is_used_once_and_not_reissued(self):
        order_id, status = self.pay_and_complete("single")
        data = status.get_json()
        self.assertEqual(data["plan"], "single")
        self.assertEqual(data["pass"]["credits"], 1)
        token = data["token"]

        full = self.analyze(passToken=token)
        self.assertEqual(full.get_json()["access"], "full")
        self.assertEqual(full.get_json()["pass"]["credits"], 0)
        self.assertEqual(safecheck.get_order(order_id)["status"], "used")

        # 같은 주문으로 크레딧을 다시 받을 수 없다
        again = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()
        self.assertTrue(again["paid"])
        self.assertTrue(again["used"])
        self.assertNotIn("token", again)
        self.assertFalse(again["pass"]["active"])

    def test_deploy_secret_rotation_reissues_same_entitlement(self):
        order_id, status = self.pay_and_complete("pass30")
        with mock.patch.dict(os.environ, {"PASS_SIGNING_SECRET": "rotated-secret"}):
            data = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()
        self.assertTrue(data["paid"])
        self.assertEqual(data["plan"], "pass30")
        self.assertGreaterEqual(data["pass"]["daysLeft"], 29)

    # ------------------------------------------------------------ 무료 맛보기 / 잠금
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
        self.assertNotIn("details", preview)
        self.assertNotIn("\n", preview["summary"])
        self.assertIn("sc_trial", r.headers.get("Set-Cookie", ""))

        r2 = self.analyze()
        self.assertEqual(r2.status_code, 402)
        self.assertEqual(r2.get_json()["code"], "payment_required")

    def test_pending_scan_opens_after_single_purchase(self):
        preview = self.analyze().get_json()["preview"]
        order_id = self.request_pay("single").get_json()["orderId"]
        self.feedback(order_id)
        token = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()["token"]

        reopened = self.analyze(passToken=token, scanId=preview["scanId"])
        body = reopened.get_json()
        self.assertEqual(body["access"], "full")
        self.assertEqual(body["result"]["details"]["items"][0]["title"], "링크 도메인")

    def test_expired_scan_without_input_returns_410(self):
        order_id, status = self.pay_and_complete("single")
        token = status.get_json()["token"]
        r = self.client.post("/api/analyze", json={"mode": "smishing", "scanId": "gone", "passToken": token})
        self.assertEqual(r.status_code, 410)
        self.assertEqual(r.get_json()["code"], "scan_expired")
        # 크레딧은 소모되지 않는다 (아직 paid)
        self.assertEqual(safecheck.get_order(order_id)["status"], "paid")

    def test_forged_pass_token_is_not_accepted(self):
        forged = (
            safecheck._b64e(jsonlib.dumps({"typ": "pass", "plan": "pass30", "exp": 9999999999}).encode())
            + ".deadbeef"
        )
        r = self.analyze(passToken=forged)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["access"], "preview")

    def test_token_signed_with_other_secret_is_rejected(self):
        good = safecheck.sign_token(safecheck.pass_payload("pass30"))
        with mock.patch.dict(os.environ, {"PASS_SIGNING_SECRET": "attacker-secret"}):
            self.assertIsNone(safecheck.verify_token(good))

    def test_legacy_monthly_token_still_grants_monthly_pass(self):
        legacy = {"v": 1, "typ": "pass", "plan": "monthly", "credits": None, "iat": int(time.time()), "exp": int(time.time()) + 86400 * 10}
        token = safecheck.sign_token(legacy)
        r = self.analyze(passToken=token)
        body = r.get_json()
        self.assertEqual(body["access"], "full")
        self.assertEqual(body["pass"]["plan"], "pass30")

    def test_missing_openai_key(self):
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            r = self.analyze()
        self.assertEqual(r.status_code, 500)
        self.assertFalse(r.get_json()["ok"])

    # ------------------------------------------------------------ 페이지/복귀
    def test_returnurl_post_redirects_to_get_with_order(self):
        r = self.client.post("/", data={"var1": "SC20261215010000-single-abcd1234", "pay_state": "4"})
        self.assertEqual(r.status_code, 303)
        self.assertIn("/?payapp_order=SC20261215010000-single-abcd1234", r.headers["Location"])

    def test_index_and_legacy_payment_routes_serve_app(self):
        for path in ["/", "/payment/success?paymentKey=pk", "/payment/fail"]:
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200)
            self.assertIn("세이프체크", r.get_data(as_text=True))

    def test_page_has_payapp_modal_and_no_toss(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("/api/payapp/request", html)
        self.assertIn('data-plan="pass30"', html)
        self.assertIn('id="payPhone"', html)
        self.assertNotIn("tosspayments.com", html)
        self.assertNotIn("TossPayments", html)

    def test_footer_business_info_present(self):
        html = self.client.get("/").get_data(as_text=True)
        for token in [
            "네이키드진컴퍼니",
            "155-23-01782",
            "홍여진",
            "서울특별시 광진구 아차산로40길 40, 2층 202호 (자양동)",
            "이메일 문의 (h_yz1314@naver.com)",
            "h_yz1314@naver.com",
            "호스팅 제공:",
            "Render",
            "통신판매업신고",
            "제 2025-서울광진-1204 호",
        ]:
            self.assertIn(token, html)
        self.assertNotIn("재발급 신청 중", html)
        self.assertNotIn("010-2063-1314", html)

    def test_report_shows_legal_disclaimer(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("변호사법 등에 따른 법률 자문이나 공인 감정이 아닙니다", html)
        self.assertIn("최종 법적·재무적 결정 전 전문가의 확인을 권장합니다", html)
        self.assertIn('id="resDisclaimer"', html)

    def test_payment_modal_warns_refund_limit(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("디지털 콘텐츠 특성상 리포트 열람 시 환불이 제한될 수 있습니다.", html)
        self.assertIn("호스팅 제공:", html)

    def test_health(self):
        self.assertTrue(self.client.get("/api/health").get_json()["ok"])

    # ------------------------------------------------------------ SEO / 소셜 공유
    def test_robots_txt_is_served_at_root(self):
        r = self.client.get("/robots.txt")
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/plain", r.headers.get("Content-Type", ""))
        body = r.get_data(as_text=True)
        self.assertIn("User-agent: *", body)
        self.assertIn("Allow: /", body)
        self.assertIn("Sitemap: https://safecheck-web.onrender.com/sitemap.xml", body)

    def test_sitemap_xml_is_served_at_root(self):
        r = self.client.get("/sitemap.xml")
        self.assertEqual(r.status_code, 200)
        self.assertIn("xml", r.headers.get("Content-Type", ""))
        body = r.get_data(as_text=True)
        self.assertIn("<loc>https://safecheck-web.onrender.com/</loc>", body)
        self.assertIn("<lastmod>2026-12-15</lastmod>", body)
        self.assertIn("<changefreq>weekly</changefreq>", body)
        self.assertIn("<priority>1.0</priority>", body)

    def test_page_has_seo_and_open_graph_meta(self):
        html = self.client.get("/").get_data(as_text=True)
        for token in [
            "<title>세이프체크 | 스미싱 문자·중고거래 사기·계약서 10초 AI 위험 판독기</title>",
            'name="description"',
            'name="keywords"',
            "스미싱 판독",
            "문자 사기 확인",
            "중고거래 사기 확인",
            "가짜 안전결제 링크",
            "부업 사기 확인",
            "계약서 독소조항 확인",
            'rel="canonical" href="https://safecheck-web.onrender.com/"',
            '<meta name="google-site-verification" content="F5X0AvHoT5Ef74x4bdu0hHwWoTiP8x0EqnTl-UNkbmA" />',
            'property="og:type" content="website"',
            'property="og:title" content="세이프체크 | 스미싱 문자·중고거래 사기·계약서 10초 AI 위험 판독기"',
            'property="og:description"',
            'property="og:url" content="https://safecheck-web.onrender.com">',
            'property="og:site_name" content="세이프체크"',
        ]:
            self.assertIn(token, html)
        head = html.split("</head>")[0]
        self.assertIn('property="og:url"', head)


class PricingPolicyTests(SafeCheckHelpers, unittest.TestCase):
    """가격 정책: 첫 정밀 리포트 1,000원 → 이후 1,900원, 30일 패스 6,900원."""

    def test_config_exposes_welcome_and_regular_price(self):
        data = self.client.get("/api/config").get_json()
        self.assertTrue(data["firstPurchaseEligible"])
        self.assertEqual(data["singlePrice"], 1000)
        self.assertEqual(data["pricing"]["single"]["amount"], 1900)
        self.assertEqual(data["pricing"]["single"]["welcomeAmount"], 1000)
        self.assertEqual(data["pricing"]["single"]["price"], 1000)
        self.assertEqual(data["pricing"]["pass30"]["amount"], 6900)
        self.assertEqual(data["pricing"]["pass30"]["price"], 6900)

    def test_first_single_report_is_1000_won(self):
        body = self.request_pay("single").get_json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["amount"], 1000)
        self.assertEqual(body["originalAmount"], 1900)
        self.assertTrue(body["welcomePrice"])
        self.assertEqual(self.payapp["payapp_calls"][-1]["price"], "1000")
        order = safecheck.get_order(body["orderId"])
        self.assertEqual(order["amount"], 1000)
        self.assertEqual(order["welcome"], 1)

    def test_welcome_price_is_used_once_per_browser(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        self.assertEqual(self.feedback(order_id).get_data(as_text=True), "SUCCESS")
        status = self.client.get("/api/payapp/status?order_id=" + order_id)
        self.assertEqual(status.get_json()["amount"], 1000)
        cookies = "; ".join(status.headers.getlist("Set-Cookie"))
        self.assertIn(safecheck.WELCOME_COOKIE, cookies)

        cfg = self.client.get("/api/config").get_json()
        self.assertFalse(cfg["firstPurchaseEligible"])
        self.assertEqual(cfg["singlePrice"], 1900)

        second = self.request_pay("single").get_json()
        self.assertEqual(second["amount"], 1900)
        self.assertFalse(second["welcomePrice"])
        self.assertEqual(self.payapp["payapp_calls"][-1]["price"], "1900")

    def test_forged_welcome_cookie_is_ignored(self):
        forged = safecheck._b64e(jsonlib.dumps({"typ": "welcome", "exp": 9999999999}).encode()) + ".deadbeef"
        r = self.client.get("/api/config", headers={"Cookie": safecheck.WELCOME_COOKIE + "=" + forged})
        self.assertTrue(r.get_json()["firstPurchaseEligible"])
        self.assertEqual(r.get_json()["singlePrice"], 1000)

    def test_same_phone_does_not_get_welcome_price_twice(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        self.feedback(order_id)
        self.client.get("/api/payapp/status?order_id=" + order_id)

        fresh = safecheck.app.test_client()  # 쿠키를 지운 새 브라우저
        again = fresh.post("/api/payapp/request", json={"plan": "single", "phone": "010-1234-5678"}).get_json()
        self.assertEqual(again["amount"], 1900)
        other = fresh.post("/api/payapp/request", json={"plan": "single", "phone": "010-2222-3333"}).get_json()
        self.assertEqual(other["amount"], 1000)  # 처음 보는 번호는 아직 첫 구매 대상

    def test_pass30_purchase_also_uses_up_the_welcome_price(self):
        order_id = self.request_pay("pass30").get_json()["orderId"]
        self.assertEqual(safecheck.get_order(order_id)["amount"], 6900)
        self.feedback(order_id)
        self.client.get("/api/payapp/status?order_id=" + order_id)
        self.assertEqual(self.client.get("/api/config").get_json()["singlePrice"], 1900)

    def test_feedback_rejects_amounts_outside_the_current_price_table(self):
        order_id = self.request_pay("single").get_json()["orderId"]
        self.assertEqual(self.feedback(order_id, price=3900).get_data(as_text=True), "SUCCESS")
        self.assertEqual(safecheck.get_order(order_id)["status"], "amount_mismatch")

        order_id2 = self.request_pay("single").get_json()["orderId"]
        self.assertEqual(self.feedback(order_id2, price=1900).get_data(as_text=True), "SUCCESS")
        self.assertEqual(safecheck.get_order(order_id2)["status"], "amount_mismatch")

        order_id3 = self.request_pay("pass30").get_json()["orderId"]
        self.assertEqual(self.feedback(order_id3, price=4900).get_data(as_text=True), "SUCCESS")
        self.assertEqual(safecheck.get_order(order_id3)["status"], "amount_mismatch")

    def test_legacy_order_with_old_price_is_not_accepted(self):
        order_id = "SC20261215000000-single-legacy1"
        safecheck.create_order(order_id, "single", 3900, "01012345678")
        self.assertEqual(self.feedback(order_id, price=3900).get_data(as_text=True), "SUCCESS")
        self.assertEqual(safecheck.get_order(order_id)["status"], "amount_mismatch")

    def test_welcome_order_records_price_and_stays_single_credit(self):
        order_id, status = self.pay_and_complete("single")
        data = status.get_json()
        self.assertEqual(data["amount"], 1000)
        self.assertTrue(data["welcomePrice"])
        self.assertEqual(data["pass"]["credits"], 1)
        full = self.analyze(passToken=data["token"])
        self.assertEqual(full.get_json()["access"], "full")
        self.assertEqual(safecheck.get_order(order_id)["status"], "used")

    def test_page_shows_new_prices(self):
        html = self.client.get("/").get_data(as_text=True)
        for token in [
            "1,000",
            "1,900",
            "6,900",
            "첫 1회 특가",
            'id="singlePriceValue"',
            'id="paywallPriceNote"',
            'id="sheetPassNote"',
        ]:
            self.assertIn(token, html)
        for token in ["3,900", "4,900", "3900", "4900"]:
            self.assertNotIn(token, html)

    def test_page_does_not_emphasize_free_wording(self):
        html = self.client.get("/").get_data(as_text=True)
        for token in ["무료", "無料", "free preview", "Free preview", "first check is free", "First check free"]:
            self.assertNotIn(token, html)
        for token in ["10초 AI 판독", "위험도와 요약 2줄을 먼저", "10-second AI check", "10秒AI判定"]:
            self.assertIn(token, html)


class ModeTests(SafeCheckHelpers, unittest.TestCase):
    """5가지 판독 모드: 스미싱 / 중고·부업 / 부동산·전월세 / 계약서 / 공문서·고지서."""

    MODES = ["smishing", "trade", "realestate", "contract", "official"]

    def analyze_mode(self, mode, text="확인 부탁드립니다"):
        client = safecheck.app.test_client()  # 모드마다 무료 맛보기를 새로 쓰기 위해 새 클라이언트
        return client.post("/api/analyze", json={"mode": mode, "text": text})

    def last_prompt(self):
        call = self.payapp["openai_calls"][-1]
        return call["messages"][0]["content"][0]["text"]

    def test_all_five_modes_return_preview(self):
        for mode in self.MODES:
            r = self.analyze_mode(mode)
            self.assertEqual(r.status_code, 200, mode)
            self.assertEqual(r.get_json()["access"], "preview", mode)

    def test_each_mode_sends_its_own_prompt(self):
        expected = {
            "smishing": "스미싱",
            "trade": "중고거래",
            "realestate": "등기부등본",
            "contract": "계약서",
            "official": "고지서",
        }
        prompts = {}
        for mode, keyword in expected.items():
            self.analyze_mode(mode)
            prompts[mode] = self.last_prompt()
            self.assertIn(keyword, prompts[mode], mode)
        self.assertEqual(len(set(prompts.values())), len(self.MODES))

    def test_trade_prompt_covers_safe_payment_and_side_job_scams(self):
        self.analyze_mode("trade", "당근에서 안전결제 링크를 보냈어요")
        prompt = self.last_prompt()
        for token in ["안전결제", "선입금", "송금증", "팀미션", "리뷰 알바", "먹튀"]:
            self.assertIn(token, prompt)

    def test_quote_is_treated_as_trade(self):
        r = self.analyze_mode("quote", "당근에서 안전결제 링크를 보냈어요")
        self.assertEqual(r.status_code, 200)
        prompt = self.last_prompt()
        self.assertIn("안전결제", prompt)
        self.assertIn("중고거래", prompt)

    def test_unknown_mode_falls_back_to_smishing(self):
        r = self.analyze_mode("bundle", "이상한 문자가 왔어요")
        self.assertEqual(r.status_code, 200)
        self.assertIn("스미싱", self.last_prompt())

    def test_page_offers_five_mode_chips(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn('class="mode-chips"', html)
        self.assertEqual(html.count('data-mode="'), 5)
        for mode in self.MODES:
            self.assertIn('data-mode="' + mode + '"', html)
        for label in ["스미싱", "중고·부업", "부동산·전월세", "계약서", "공문서·고지서"]:
            self.assertIn(label, html)
        self.assertNotIn("견적서", html)
        for placeholder in ["가짜 안전결제 링크", "등기부등본·전월세", "법원·검찰·과태료"]:
            self.assertIn(placeholder, html)


try:
    import pymupdf as _pdfmod
except ImportError:  # pragma: no cover
    try:
        import fitz as _pdfmod
    except ImportError:
        _pdfmod = None

PDF_LIB_READY = _pdfmod is not None


def make_pdf(*page_texts, font="korea"):
    """글자가 들어간 최소 PDF를 만든다(테스트용)."""
    doc = _pdfmod.open()
    for text in page_texts:
        page = doc.new_page()
        if text:
            page.insert_text((72, 72), text, fontsize=12, fontname=font)
    return doc.tobytes()


def make_scanned_pdf():
    """글자 없이 그림만 있는 페이지(=스캔 PDF 흉내)."""
    doc = _pdfmod.open()
    page = doc.new_page()
    pix = _pdfmod.Pixmap(_pdfmod.csRGB, _pdfmod.IRect(0, 0, 240, 240), 0)
    pix.set_rect(pix.irect, (250, 250, 250))
    page.insert_image(_pdfmod.Rect(60, 60, 320, 320), stream=pix.tobytes("png"))
    return doc.tobytes()


def make_locked_pdf():
    doc = _pdfmod.open()
    doc.new_page().insert_text((72, 72), "locked contract 2025")
    return doc.tobytes(encryption=_pdfmod.PDF_ENCRYPT_AES_256, owner_pw="owner", user_pw="1122")


@unittest.skipUnless(PDF_LIB_READY, "PyMuPDF가 필요합니다")
class PdfAnalyzeTests(SafeCheckHelpers, unittest.TestCase):
    """PDF 업로드 · 판독 (텍스트 추출 + 페이지 이미지 렌더링 + 오류 안내)."""

    def pdf_data_url(self, pdf_bytes, mime="application/pdf"):
        return "data:" + mime + ";base64," + base64.b64encode(pdf_bytes).decode("ascii")

    def post_pdf(self, pdf_bytes=None, **extra):
        body = {"mode": "quote", "text": ""}
        if pdf_bytes is not None:
            body["pdf"] = self.pdf_data_url(pdf_bytes)
        body.update(extra)
        return self.client.post("/api/analyze", json=body)

    def last_prompt(self):
        call = self.payapp["openai_calls"][-1]
        content = call["messages"][0]["content"]
        texts = [part["text"] for part in content if part.get("type") == "text"]
        images = [part["image_url"]["url"] for part in content if part.get("type") == "image_url"]
        return ("\n".join(texts), images, call)

    # ---------------------------------------------------------- 정상 판독
    def test_pdf_text_and_page_image_are_sent_to_ai(self):
        pdf = make_pdf("인테리어 견적서 총액 1,000,000원")
        r = self.post_pdf(pdf)
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["access"], "preview")
        self.assertTrue(data["preview"]["scanId"])
        self.assertIn("sc_trial", r.headers.get("Set-Cookie", ""))

        prompt, images, call = self.last_prompt()
        self.assertEqual(call["model"], "gpt-4o-mini")
        self.assertIn("1,000,000", prompt)
        self.assertIn("[1페이지]", prompt)
        self.assertIn("PDF 전체 1페이지", prompt)
        self.assertEqual(len(images), 1)
        self.assertTrue(images[0].startswith("data:image/jpeg;base64,"))
        self.assertEqual(call["messages"][0]["content"][1]["image_url"]["detail"], "high")

    def test_pdf_text_is_combined_with_typed_text(self):
        pdf = make_pdf("계약서 제3조 위약금 30%")
        r = self.post_pdf(pdf, mode="contract", text="추가로 확인할 조항: 자동 갱신")
        self.assertEqual(r.status_code, 200)
        prompt, _, _ = self.last_prompt()
        self.assertIn("자동 갱신", prompt)
        self.assertIn("위약금 30%", prompt)

    def test_scanned_pdf_is_rendered_for_vision(self):
        pdf = make_scanned_pdf()
        r = self.post_pdf(pdf)
        self.assertEqual(r.status_code, 200)
        prompt, images, _ = self.last_prompt()
        self.assertEqual(len(images), 1)
        self.assertIn("스캔 페이지", prompt)
        self.assertNotIn("[입력 텍스트]", prompt)

    def test_only_first_pages_are_rendered_but_all_text_is_read(self):
        pdf = make_pdf(*[f"계약서 {i}페이지 조항 내용입니다" for i in range(1, 6)])
        r = self.post_pdf(pdf, mode="contract")
        self.assertEqual(r.status_code, 200)
        prompt, images, _ = self.last_prompt()
        self.assertEqual(len(images), safecheck.PDF_RENDER_PAGES)
        self.assertIn("앞 3페이지", prompt)
        self.assertIn("[5페이지]", prompt)

    def test_pdf_with_pass_returns_full_report(self):
        pdf = make_pdf("견적서 항목별 금액 500,000 / 500,000")
        token = safecheck.sign_token(safecheck.pass_payload("pass30"))
        r = self.post_pdf(pdf, passToken=token)
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["access"], "full")
        self.assertEqual(body["result"]["details"]["items"][0]["title"], "링크 도메인")

    def test_raw_base64_pdf_without_data_prefix_is_accepted(self):
        pdf = make_pdf("합계 250,000원")
        r = self.client.post(
            "/api/analyze", json={"mode": "quote", "pdf": base64.b64encode(pdf).decode("ascii")}
        )
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])

    def test_multipart_pdf_upload_works(self):
        pdf = make_pdf("방염 출력 원단 단가 12,000원")
        r = self.client.post(
            "/api/analyze",
            data={"mode": "quote", "pdf": (io.BytesIO(pdf), "견적서.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r.status_code, 200)
        prompt, images, _ = self.last_prompt()
        self.assertIn("방염 출력 원단", prompt)
        self.assertEqual(len(images), 1)

    def test_image_upload_still_works_as_before(self):
        r = self.client.post(
            "/api/analyze", json={"mode": "smishing", "image": base64.b64encode(b"fakejpg").decode()}
        )
        self.assertEqual(r.status_code, 200)
        _, images, _ = self.last_prompt()
        self.assertEqual(len(images), 1)
        self.assertTrue(images[0].startswith("data:image/jpeg;base64,"))

    # ---------------------------------------------------------- 오류 안내
    def test_pdf_too_large_returns_friendly_error(self):
        pdf = make_pdf("큰 파일 흉내")
        with mock.patch.object(safecheck, "PDF_MAX_BYTES", 200):
            r = self.post_pdf(pdf)
        self.assertEqual(r.status_code, 413)
        body = r.get_json()
        self.assertEqual(body["code"], "pdf_too_large")
        self.assertIn("너무 커요", body["error"])
        self.assertEqual(self.payapp["openai_calls"], [])

    def test_pdf_too_many_pages_returns_friendly_error(self):
        pdf = make_pdf("1페이지", "2페이지", "3페이지")
        with mock.patch.object(safecheck, "PDF_MAX_PAGES", 2):
            r = self.post_pdf(pdf)
        self.assertEqual(r.status_code, 400)
        body = r.get_json()
        self.assertEqual(body["code"], "pdf_too_many_pages")
        self.assertIn("최대 2페이지", body["error"])
        self.assertEqual(self.payapp["openai_calls"], [])

    def test_locked_pdf_returns_friendly_error(self):
        r = self.post_pdf(make_locked_pdf())
        self.assertEqual(r.status_code, 400)
        body = r.get_json()
        self.assertEqual(body["code"], "pdf_locked")
        self.assertIn("암호", body["error"])
        self.assertEqual(self.payapp["openai_calls"], [])

    def test_broken_pdf_returns_friendly_error_and_keeps_trial(self):
        r = self.post_pdf(b"this is not a pdf file at all")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.get_json()["code"], "pdf_invalid")
        self.assertNotIn("sc_trial", r.headers.get("Set-Cookie", ""))

    def test_invalid_base64_pdf_returns_friendly_error(self):
        r = self.client.post("/api/analyze", json={"mode": "quote", "pdf": "data:application/pdf;base64,@@@"})
        self.assertEqual(r.status_code, 400)
        self.assertIn(r.get_json()["code"], ("pdf_invalid", "pdf_empty"))

    def test_empty_pdf_field_without_other_input_is_empty_input(self):
        r = self.client.post("/api/analyze", json={"mode": "quote", "pdf": ""})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.get_json()["code"], "empty_input")

    def test_pdf_upload_after_trial_is_paywalled(self):
        self.assertEqual(self.analyze().status_code, 200)  # 무료 맛보기 소진
        r = self.post_pdf(make_pdf("두 번째 견적서"))
        self.assertEqual(r.status_code, 402)
        self.assertEqual(r.get_json()["code"], "payment_required")

    def test_pending_pdf_scan_opens_after_purchase(self):
        preview = self.post_pdf(make_pdf("견적서 총액 1,000,000원")).get_json()["preview"]
        order_id = self.request_pay("single").get_json()["orderId"]
        self.feedback(order_id)
        token = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()["token"]
        reopened = self.client.post(
            "/api/analyze", json={"mode": "quote", "scanId": preview["scanId"], "passToken": token}
        )
        self.assertEqual(reopened.get_json()["access"], "full")

    # ---------------------------------------------------------- 화면 · 설정
    def test_config_reports_pdf_limits(self):
        data = self.client.get("/api/config").get_json()
        self.assertTrue(data["pdf"]["supported"])
        self.assertEqual(data["pdf"]["maxMb"], 15)
        self.assertEqual(data["pdf"]["maxPages"], 10)

    def test_page_offers_pdf_upload_and_pdf_preview(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn('accept="image/*,.pdf,application/pdf"', html)
        self.assertIn('id="pdfChip"', html)
        self.assertIn("사진 또는 PDF", html)
        self.assertIn("PDF는 15MB", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
