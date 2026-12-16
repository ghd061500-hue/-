"""세이프체크 유료 정밀 리포트 '1회 PDF 저장·1회용 공유 링크' 테스트.

실행: python3 -m pytest -q   또는   python3 -m unittest discover -s tests -v
OpenAI·페이앱 호출은 가짜 응답으로 대체하고, DB는 테스트마다 새 임시 파일을 쓴다.
"""

import json as jsonlib
import os
import shutil
import sys
import tempfile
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


def make_post(openai_payload=None):
    def fake_post(url, headers=None, json=None, data=None, timeout=None, **kwargs):
        if "openai.com" in url:
            content = jsonlib.dumps(openai_payload or AI_RESULT, ensure_ascii=False)
            return FakeResp(200, payload={"choices": [{"message": {"content": content}}]})
        if "api.payapp.kr" in url:
            return FakeResp(200, text=PAYAPP_OK)
        raise AssertionError("예상하지 못한 외부 호출: " + url)

    return fake_post


class ReportShareTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="safecheck-share-")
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
        self.requests = {}
        self.set_ai_result(AI_RESULT)
        self.patcher = mock.patch.object(safecheck.requests, "post", side_effect=lambda *a, **k: self._fake_post(*a, **k))
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

        self.client = safecheck.app.test_client()

    def _fake_post(self, url, headers=None, json=None, data=None, timeout=None, **kwargs):
        return self.fake_post(url, headers=None, json=json, data=data, timeout=timeout, **kwargs)

    def set_ai_result(self, payload):
        self.fake_post = make_post(payload)

    # ------------------------------------------------------------ helpers
    def analyze(self, client=None, **payload):
        client = client or self.client
        body = {"mode": "smishing", "text": "등기소 문자입니다 http://gove-kr.xyz"}
        body.update(payload)
        return client.post("/api/analyze", json=body)

    def buy_pass30(self):
        order_id = self.client.post("/api/payapp/request", json={"plan": "pass30", "phone": "010-1234-5678"}).get_json()["orderId"]
        order = safecheck.get_order(order_id)
        fb = self.client.post(
            "/api/payapp/feedback",
            data={
                "userid": PAYAPP_USERID,
                "linkkey": PAYAPP_LINKKEY,
                "linkval": PAYAPP_LINKVAL,
                "mul_no": "2000123",
                "goodname": "세이프체크 30일 무제한 패스",
                "price": str(order["amount"]),
                "recvphone": "01012345678",
                "pay_state": "4",
                "pay_type": "카드",
                "pay_date": "2026-12-16 15:00:00",
                "var1": order_id,
                "var2": "pass30",
            },
        )
        self.assertEqual(fb.get_data(as_text=True), "SUCCESS")
        status = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()
        self.assertTrue(status["paid"])
        return status["token"]

    def paid_report(self, token=None):
        token = token or self.buy_pass30()
        r = self.analyze(passToken=token)
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["access"], "full")
        self.assertTrue(data.get("reportToken"))
        self.assertTrue(data.get("reportId"))
        return data

    def share(self, token):
        return self.client.post("/api/report/share", json={"reportToken": token})

    def mark_pdf(self, token):
        return self.client.post("/api/report/mark-pdf", json={"reportToken": token})

    # ------------------------------------------------------------ 무료 맛보기 차단
    def test_free_preview_exposes_no_report_token_and_cannot_share(self):
        data = self.analyze().get_json()
        self.assertEqual(data["access"], "preview")
        self.assertNotIn("reportToken", data)
        self.assertNotIn("reportId", data)
        self.assertNotIn("report", data)

        # 맛보기에는 토큰이 없으므로 공유·PDF 저장 모두 거절된다.
        self.assertEqual(self.client.post("/api/report/share", json={}).status_code, 403)
        self.assertEqual(self.client.post("/api/report/share", json={"scanId": data["preview"]["scanId"]}).status_code, 403)
        self.assertEqual(self.client.post("/api/report/mark-pdf", json={}).status_code, 403)
        # 위조 토큰도 거절
        self.assertEqual(self.share("forged.token").status_code, 403)
        self.assertEqual(self.mark_pdf("forged.token").status_code, 403)

    def test_preview_share_token_from_other_kind_is_rejected(self):
        # pass 토큰(typ=pass)을 리포트 토큰 자리에 넣어도 거절된다.
        token = self.buy_pass30()
        self.assertEqual(self.share(token).status_code, 403)
        self.assertEqual(self.mark_pdf(token).status_code, 403)

    # ------------------------------------------------------------ 공유 링크 1회 발급
    def test_share_link_issued_only_once_per_report(self):
        data = self.paid_report()
        first = self.share(data["reportToken"])
        self.assertEqual(first.status_code, 200)
        body = first.get_json()
        self.assertTrue(body["ok"])
        self.assertTrue(body["url"].endswith("/r/" + data["reportId"]))
        self.assertEqual(body["expiresAfterViews"], 1)

        second = self.share(data["reportToken"])
        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.get_json()["code"], "share_already_used")

        # 다른 유료 리포트는 자기 몫의 공유 링크를 따로 1회 발급받는다.
        other = self.paid_report()
        self.assertNotEqual(other["reportId"], data["reportId"])
        self.assertEqual(self.share(other["reportToken"]).status_code, 200)
        self.assertEqual(self.share(other["reportToken"]).status_code, 409)

    # ------------------------------------------------------------ 1회 열람 후 만료
    def test_share_link_single_view_then_expired(self):
        data = self.paid_report()
        share = self.share(data["reportToken"]).get_json()
        path = "/r/" + data["reportId"]

        # 발급 전에는 열 수 없다(링크가 아직 존재하지 않음).
        fresh = self.paid_report()
        self.assertEqual(self.client.get("/r/" + fresh["reportId"]).status_code, 404)

        first = self.client.get(path)
        self.assertEqual(first.status_code, 200)
        html = first.get_data(as_text=True)
        self.assertIn("링크 도메인", html)
        self.assertIn("등기소를 사칭한 문자입니다", html)
        self.assertIn("1회 열람 전용", html)
        self.assertEqual(first.headers.get("Cache-Control"), "no-store, no-cache, must-revalidate, private")
        self.assertIn("noindex", first.headers.get("X-Robots-Tag", ""))

        second = self.client.get(path)
        self.assertEqual(second.status_code, 410)
        expired = second.get_data(as_text=True)
        self.assertIn("만료된 리포트입니다", expired)
        self.assertIn("1회 열람이 완료되어 만료된 리포트입니다", expired)
        self.assertNotIn("링크 도메인", expired)

        row = safecheck.get_saved_report(data["reportId"])
        self.assertEqual(row["view_count"], 1)
        self.assertEqual(row["max_views"], 1)
        self.assertTrue(share["url"].endswith(path))

    def test_unknown_share_link_is_404(self):
        r = self.client.get("/r/nonexistent-report-id")
        self.assertEqual(r.status_code, 404)
        self.assertIn("리포트를 찾을 수 없습니다", r.get_data(as_text=True))

    # ------------------------------------------------------------ PDF 저장 1회 제한
    def test_pdf_save_allowed_only_once_per_report(self):
        data = self.paid_report()
        first = self.mark_pdf(data["reportToken"])
        self.assertEqual(first.status_code, 200)
        self.assertTrue(first.get_json()["pdfUsed"])
        row = safecheck.get_saved_report(data["reportId"])
        self.assertEqual(row["pdf_used"], 1)

        second = self.mark_pdf(data["reportToken"])
        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.get_json()["code"], "pdf_already_used")

        # 공유 링크 발급과 PDF 저장은 서로 다른 1회 한도다.
        self.assertEqual(self.share(data["reportToken"]).status_code, 200)

    def test_pdf_limit_is_per_report(self):
        a = self.paid_report()
        b = self.paid_report()
        self.assertEqual(self.mark_pdf(a["reportToken"]).status_code, 200)
        self.assertEqual(self.mark_pdf(b["reportToken"]).status_code, 200)

    def test_report_token_cannot_act_on_another_report(self):
        a = self.paid_report()
        b = self.paid_report()
        # a의 토큰으로는 b의 리포트 ID를 직접 지정해도 a에만 적용된다.
        r = self.client.post("/api/report/mark-pdf", json={"reportToken": a["reportToken"], "reportId": b["reportId"]})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["reportId"], a["reportId"])
        self.assertEqual(safecheck.get_saved_report(a["reportId"])["pdf_used"], 1)
        self.assertEqual(safecheck.get_saved_report(b["reportId"])["pdf_used"], 0)

    # ------------------------------------------------------------ 저장 내용·이스케이프·단건권
    def test_saved_report_stores_only_analysis_json_not_source(self):
        data = self.paid_report()
        row = safecheck.get_saved_report(data["reportId"])
        stored = jsonlib.loads(row["report_json"])
        self.assertEqual(stored["result"]["score"], 88)
        self.assertIn("report_guide", stored)
        raw = row["report_json"]
        # 업로드 원문·원본 파일은 저장하지 않는다.
        self.assertNotIn("등기소 문자입니다 http://gove-kr.xyz", raw)
        self.assertNotIn("image", stored)
        self.assertNotIn("pdf", stored)
        self.assertEqual(row["mode"], "smishing")
        self.assertEqual(row["lang"], "ko")

    def test_shared_page_escapes_html_from_ai_result(self):
        evil = dict(AI_RESULT)
        evil["summary"] = "<script>alert('x')</script> 요약"
        evil["reasons"] = ["<img src=x onerror=alert(1)>"]
        self.set_ai_result(evil)
        data = self.paid_report()
        self.assertEqual(self.share(data["reportToken"]).status_code, 200)
        r = self.client.get("/r/" + data["reportId"])
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;", html)

    def test_single_credit_report_also_gets_one_time_actions(self):
        order_id = self.client.post("/api/payapp/request", json={"plan": "single", "phone": "010-1234-5678"}).get_json()["orderId"]
        order = safecheck.get_order(order_id)
        self.client.post(
            "/api/payapp/feedback",
            data={
                "userid": PAYAPP_USERID,
                "linkkey": PAYAPP_LINKKEY,
                "linkval": PAYAPP_LINKVAL,
                "mul_no": "2000123",
                "price": str(order["amount"]),
                "pay_state": "4",
                "var1": order_id,
                "var2": "single",
            },
        )
        token = self.client.get("/api/payapp/status?order_id=" + order_id).get_json()["token"]
        data = self.analyze(passToken=token).get_json()
        self.assertEqual(data["access"], "full")
        self.assertEqual(data["pass"]["credits"], 0)
        self.assertTrue(data["reportToken"])
        self.assertEqual(self.share(data["reportToken"]).status_code, 200)

    # ------------------------------------------------------------ 프론트엔드 정적 확인
    def test_frontend_has_one_time_buttons_print_css_and_i18n(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        html = open(os.path.join(root, "public", "index.html"), encoding="utf-8").read()
        for needle in (
            'id="reportActions"',
            'id="pdfSaveBtn"',
            'id="shareLinkBtn"',
            "@media print",
            "pdfSaveLabel",
            "shareLinkLabel",
            "/api/report/share",
            "/api/report/mark-pdf",
            "window.print()",
            "share.pdfBtn",
            "share.shareBtn",
            "share.pdfDone",
            "share.shareDone",
        ):
            self.assertIn(needle, html, needle)
        # 세 언어 모두 문구가 들어 있다.
        for phrase in ("PDF 저장 (1회 가능)", "Save as PDF (1 use)", "PDF保存（1回まで）"):
            self.assertIn(phrase, html)
        # 액션 바는 유료 리포트 본문(#fullArea) 안에 있어 무료 맛보기에서는 숨겨진다.
        full_start = html.index('id="fullArea"')
        actions_start = html.index('id="reportActions"')
        self.assertLess(full_start, actions_start)
        self.assertIn('hidden', html[full_start:actions_start])


if __name__ == "__main__":
    unittest.main()
