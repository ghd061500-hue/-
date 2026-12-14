"""세이프체크 결제(페이앱)·잠금 구조 로컬 테스트.

실행: python3 -m pytest -q   또는   python3 -m unittest discover -s tests -v
OpenAI / 페이앱 호출은 모두 가짜 응답으로 대체한다.
"""

import hashlib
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
    state = {"payapp_calls": []}

    def fake_post(url, headers=None, json=None, data=None, timeout=None, **kwargs):
        if "openai.com" in url:
            content = jsonlib.dumps(openai_payload or AI_RESULT, ensure_ascii=False)
            return FakeResp(200, payload={"choices": [{"message": {"content": content}}]})
        if "api.payapp.kr" in url:
            state["payapp_calls"].append(dict(data or {}))
            text = responses.pop(0) if len(responses) > 1 else responses[0]
            return FakeResp(200, text=text)
        raise AssertionError("예상하지 못한 외부 호출: " + url)

    return fake_post, state


class SafeCheckTestCase(unittest.TestCase):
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
        form = {
            "userid": PAYAPP_USERID,
            "linkkey": PAYAPP_LINKKEY,
            "linkval": PAYAPP_LINKVAL,
            "mul_no": "2000123",
            "goodname": "세이프체크 1회 정밀 판독",
            "price": str(price if price is not None else 3900),
            "recvphone": "01012345678",
            "pay_state": pay_state,
            "pay_type": "카드",
            "pay_date": "2026-12-15 01:00:00",
            "var1": order_id,
            "var2": "single",
        }
        form.update(extra)
        return self.client.post("/api/payapp/feedback", data=form)

    def pay_and_complete(self, plan="pass30", price=None):
        """결제 요청 → 페이앱 승인 feedback → 상태 확인까지 한 번에."""
        order_id = self.request_pay(plan).get_json()["orderId"]
        amount = price if price is not None else safecheck.PLANS[plan]["amount"]
        fb = self.feedback(order_id, price=amount)
        self.assertEqual(fb.get_data(as_text=True), "SUCCESS")
        return order_id, self.client.get("/api/payapp/status?order_id=" + order_id)

    # ------------------------------------------------------------ 설정
    def test_config_reports_payapp(self):
        data = self.client.get("/api/config").get_json()
        self.assertTrue(data["payappConfigured"])
        self.assertTrue(data["trialAvailable"])
        self.assertFalse(data["pass"]["active"])
        self.assertEqual(data["pricing"]["single"]["amount"], 3900)
        self.assertEqual(data["pricing"]["pass30"]["amount"], 4900)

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
        self.assertEqual(sent["price"], "3900")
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
        self.assertEqual(order["amount"], 3900)
        self.assertEqual(order["mul_no"], "2000123")

    def test_payapp_request_pass30_uses_4900(self):
        r = self.request_pay("pass30")
        self.assertEqual(r.status_code, 200)
        sent = self.payapp["payapp_calls"][-1]
        self.assertEqual(sent["price"], "4900")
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
        fb = self.feedback(order_id, price=4900)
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
        self.assertEqual(data["amount"], 4900)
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
                "price": "3900",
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
                "price": "3900",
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
        fb = self.feedback(order_id, pay_state="9", price=4900)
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
                "price": "3900",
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
        for token in ["네이키드진", "155-23-01782", "홍여진", "서울 광진구 아차산로40길 40 202호", "010-2063-1314", "h_yz1314@naver.com", "재발급 신청 중"]:
            self.assertIn(token, html)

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
            "<title>세이프체크 | 스미싱 문자·바가지 견적서·계약서 10초 AI 위험 판독기</title>",
            'name="description"',
            'name="keywords"',
            "스미싱 판독",
            "문자 사기 확인",
            "인테리어 견적서 비교",
            "컴퓨터 견적 검토",
            "계약서 독소조항 확인",
            'rel="canonical" href="https://safecheck-web.onrender.com/"',
            '<meta name="google-site-verification" content="F5X0AvHoT5Ef74x4bdu0hHwWoTiP8x0EqnTl-UNkbmA" />',
            'property="og:type" content="website"',
            'property="og:title" content="세이프체크 | 스미싱 문자·바가지 견적서·계약서 10초 AI 위험 판독기"',
            'property="og:description"',
            'property="og:url" content="https://safecheck-web.onrender.com">',
            'property="og:site_name" content="세이프체크"',
        ]:
            self.assertIn(token, html)
        head = html.split("</head>")[0]
        self.assertIn('property="og:url"', head)


if __name__ == "__main__":
    unittest.main(verbosity=2)
