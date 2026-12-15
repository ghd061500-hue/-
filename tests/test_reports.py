"""세이프체크 제보 DB(scam_reports)·신고 도우미 테스트.

실행: python3 -m pytest -q
OpenAI 호출은 가짜 응답으로 대체하고, DB는 테스트마다 새 임시 파일을 쓴다.
"""

import hashlib
import json as jsonlib
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as safecheck  # noqa: E402
import scam_reports  # noqa: E402

SMISHING_TEXT = (
    "[국민은행] 고객님 대출 안내입니다. 010-1234-5678 로 연락 주세요. "
    "http://gove-kr.xyz/login?token=abc 접속 후 확인. "
    "입금 계좌 110-123-456789 (예금주 김사기)"
)

AI_RESULT = {
    "level": "danger",
    "score": 91,
    "summary": "등기소를 사칭한 스미싱 문자입니다. 링크로 악성앱 설치를 유도합니다.",
    "reasons": ["발신번호가 기관 번호와 무관", "도메인 철자 변조(gove-kr.xyz)", "앱 설치 유도"],
    "action": "링크를 누르지 말고 문자를 삭제한 뒤 118에 신고하세요.",
    "details": {
        "verdict_line": "스미싱 가능성 매우 높음",
        "items": [
            {"title": "링크 도메인", "detail": "gove-kr.xyz 는 정부 도메인이 아닙니다.",
             "severity": "high", "fix": "접속하지 말고 삭제"},
            {"title": "계좌", "detail": "110-123-456789 로 입금을 요구합니다.",
             "severity": "high", "fix": "송금하지 마세요"},
        ],
        "next_steps": ["문자 삭제", "경찰청 사이버범죄 신고시스템(ecrm.police.go.kr)에 신고"],
    },
}


class FakeResp:
    def __init__(self, status_code=200, text="", payload=None):
        self.status_code = status_code
        self.text = text
        self._payload = payload

    def json(self):
        if self._payload is not None:
            return self._payload
        return jsonlib.loads(self.text)


def make_post(payload=None):
    def fake_post(url, headers=None, json=None, data=None, timeout=None, **kwargs):
        if "openai.com" in url:
            content = jsonlib.dumps(payload or AI_RESULT, ensure_ascii=False)
            return FakeResp(200, payload={"choices": [{"message": {"content": content}}]})
        raise AssertionError("예상하지 못한 외부 호출: " + url)

    return fake_post


class ReportTestBase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="safecheck-reports-")
        self.db_file = os.path.join(self.tmpdir, "safecheck.db")
        self.env = mock.patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "sk-test",
                "PAYAPP_USERID": "nakedjean",
                "PAYAPP_LINKKEY": "test-link-key",
                "PAYAPP_LINKVAL": "test-link-val",
                "PAYAPP_REQUESTKEY": "test-request-key",
                "PASS_SIGNING_SECRET": "unit-test-signing-secret",
                "SAFECHECK_DB": self.db_file,
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        safecheck._PENDING.clear()

        patcher = mock.patch.object(safecheck.requests, "post", side_effect=make_post())
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = safecheck.app.test_client()

    # ------------------------------------------------------------ helpers
    def report(self, targets, mode="smishing", client=None, ip="203.0.113.10"):
        client = client or self.client
        return client.post(
            "/api/report-scam",
            json={"targets": targets, "mode": mode},
            headers={"X-Forwarded-For": ip},
        )

    def analyze(self, text=SMISHING_TEXT, mode="smishing", client=None):
        client = client or self.client
        return client.post("/api/analyze", json={"mode": mode, "text": text})

    def db_rows(self, table, sql="SELECT * FROM " + "{t}"):
        conn = sqlite3.connect(self.db_file)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in conn.execute(sql.format(t=table))]
        finally:
            conn.close()


class NormalizeTests(unittest.TestCase):
    def test_phone_variants_normalize_the_same(self):
        variants = ["010-1234-5678", "01012345678", "+82 10 1234 5678", "010 1234 5678", "(010)1234-5678"]
        for value in variants:
            self.assertEqual(scam_reports.normalize_phone(value), "01012345678", value)

    def test_phone_rejects_non_phone_numbers(self):
        for value in ["155-23-01782", "2026-12-15", "1,000,000", "880101-1234567", "", None]:
            self.assertEqual(scam_reports.normalize_phone(value), "", str(value))

    def test_phone_accepts_landline_and_service_numbers(self):
        self.assertEqual(scam_reports.normalize_phone("02-123-4567"), "021234567")
        self.assertEqual(scam_reports.normalize_phone("070-1234-5678"), "07012345678")
        self.assertEqual(scam_reports.normalize_phone("1588-1234"), "15881234")

    def test_domain_normalization(self):
        self.assertEqual(scam_reports.normalize_domain("HTTP://WWW.Gove-KR.xyz:8080/a?b=1"), "gove-kr.xyz")
        self.assertEqual(scam_reports.normalize_domain("abuser@gove-kr.xyz"), "gove-kr.xyz")
        self.assertEqual(scam_reports.normalize_domain("사진.jpg"), "")
        self.assertEqual(scam_reports.normalize_domain("보고서.pdf"), "")
        self.assertEqual(scam_reports.normalize_domain("155.23.01782"), "")

    def test_url_path_normalized(self):
        info = scam_reports.normalize_url("https://WWW.Gove-KR.xyz/Login//Check/?q=1#x")
        self.assertEqual(info["host"], "gove-kr.xyz")
        self.assertEqual(info["path"], "/login/check")

    def test_account_is_masked_and_hashed(self):
        target = scam_reports.normalize_target("account", "110-123-456789")
        self.assertIsNotNone(target)
        self.assertTrue(target["key"].startswith("account:"))
        self.assertNotIn("110123456789", target["key"])
        self.assertIn("*", target["masked"])
        # 제보 버튼이 되돌려 보낼 수 있도록 정규화된 숫자는 들고 있되, DB에는 남기지 않는다.
        self.assertEqual(target["value"], "110123456789")

    def test_phone_masked(self):
        self.assertEqual(scam_reports.mask_phone("01012345678"), "010-****-5678")
        self.assertEqual(scam_reports.mask_phone("0212345678"), "02-****-5678")

    def test_official_domains_are_not_targets(self):
        self.assertTrue(scam_reports.is_safe_host("ecrm.police.go.kr"))
        self.assertTrue(scam_reports.is_safe_host("www.fss.or.kr"))
        self.assertIsNone(scam_reports.normalize_target("domain", "police.go.kr"))
        self.assertFalse(scam_reports.is_safe_host("gove-kr.xyz"))


class ExtractTests(unittest.TestCase):
    def test_extracts_phone_url_and_account(self):
        suspects = scam_reports.extract_suspects(SMISHING_TEXT)
        types = {item["type"] for item in suspects}
        self.assertIn("phone", types)
        self.assertIn("url", types)
        self.assertIn("account", types)
        phone = next(item for item in suspects if item["type"] == "phone")
        self.assertEqual(phone["value"], "01012345678")
        url = next(item for item in suspects if item["type"] == "url")
        self.assertEqual(url["value"], "gove-kr.xyz/login")

    def test_url_preferred_over_bare_domain(self):
        text = "http://gove-kr.xyz/login 그리고 gove-kr.xyz"
        hosts = [item for item in scam_reports.extract_suspects(text) if item["type"] in ("url", "domain")]
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["type"], "url")
        self.assertEqual(hosts[0]["value"], "gove-kr.xyz/login")

    def test_extracts_from_ai_result_when_text_has_none(self):
        result = {
            "summary": "가짜 링크 안내",
            "details": {"items": [{"title": "링크", "detail": "http://scam-site.co.kr/pay 에 접속"}]},
        }
        suspects = scam_reports.extract_suspects("", result)
        values = [item["value"] for item in suspects]
        self.assertIn("scam-site.co.kr/pay", values)

    def test_official_link_not_extracted(self):
        text = "경찰청(https://ecrm.police.go.kr)과 금감원(https://www.fss.or.kr)에 신고하세요"
        self.assertEqual(scam_reports.extract_suspects(text), [])

    def test_extraction_limit(self):
        text = " ".join(f"010-1234-{index:04d}" for index in range(1, 20))
        self.assertEqual(len(scam_reports.extract_suspects(text)), 6)


class ReportDbTests(ReportTestBase):
    def test_report_saves_and_returns_counts(self):
        response = self.report([{"type": "phone", "value": "010-1234-5678"}])
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["saved"], 1)
        self.assertEqual(data["duplicates"], 0)
        self.assertEqual(data["targets"][0]["report_count"], 1)
        self.assertIn("고마워요", data["message"])
        self.assertEqual(data["community_reports"]["total_reports"], 1)
        self.assertIn("세이프체크 이용자 1명", data["community_reports"]["badge"])

        rows = self.db_rows("scam_reports")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["target_key"], "phone:01012345678")
        self.assertEqual(row["target_type"], "phone")
        self.assertEqual(row["mode"], "smishing")
        self.assertEqual(row["report_count"], 1)
        self.assertEqual(row["reporter_count"], 1)
        self.assertTrue(row["last_reported_at"])

    def test_same_session_cannot_repeat_within_window(self):
        first = self.report([{"type": "phone", "value": "010-1234-5678"}]).get_json()
        second = self.report([{"type": "phone", "value": "01012345678"}]).get_json()
        self.assertEqual(first["saved"], 1)
        self.assertEqual(second["saved"], 0)
        self.assertEqual(second["duplicates"], 1)
        self.assertTrue(second["targets"][0]["already"])
        self.assertIn("중복", second["message"])
        self.assertEqual(second["community_reports"]["total_reports"], 1)

    def test_cookie_cleared_still_blocked_by_ip(self):
        first_client = safecheck.app.test_client()
        first = self.report([{"type": "phone", "value": "010-2222-3333"}], client=first_client).get_json()
        other_client = safecheck.app.test_client()  # 쿠키 없는 새 세션, 같은 IP
        second = self.report([{"type": "phone", "value": "010-2222-3333"}], client=other_client).get_json()
        self.assertEqual(first["saved"], 1)
        self.assertEqual(second["saved"], 0)

    def test_different_visitors_accumulate(self):
        self.report([{"type": "domain", "value": "gove-kr.xyz"}], ip="203.0.113.1")
        other = safecheck.app.test_client()
        data = self.report(
            [{"type": "domain", "value": "GOVE-KR.xyz"}], client=other, ip="198.51.100.7"
        ).get_json()
        self.assertEqual(data["saved"], 1)
        self.assertEqual(data["community_reports"]["total_reports"], 2)
        self.assertEqual(data["community_reports"]["reporter_total"], 2)
        self.assertIn("2명", data["community_reports"]["badge"])
        rows = self.db_rows("scam_reports")
        self.assertEqual(rows[0]["report_count"], 2)
        self.assertEqual(rows[0]["reporter_count"], 2)

    def test_rate_limited_after_many_reports(self):
        statuses = []
        for batch in range(5):
            targets = [
                {"type": "phone", "value": f"010-9000-{batch * 5 + index:04d}"} for index in range(5)
            ]
            statuses.append(self.report(targets, ip="203.0.113.99").status_code)
        self.assertEqual(statuses[:4], [200, 200, 200, 200])
        self.assertEqual(statuses[4], 429)
        data = self.report([{"type": "phone", "value": "010-7777-0001"}], ip="203.0.113.99").get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["code"], "rate_limited")

    def test_invalid_target_rejected(self):
        for targets in ([], [{"type": "unknown", "value": "x"}], [{"type": "phone", "value": "abc"}],
                        [{"type": "phone", "value": "010-1111-2222"}] * 6):
            response = self.report(targets)
            self.assertEqual(response.status_code, 400, targets)
            self.assertFalse(response.get_json()["ok"])

    def test_no_message_text_is_stored(self):
        self.report([{"type": "phone", "value": "010-1234-5678"}])
        events = self.db_rows("scam_report_events")
        self.assertEqual(len(events), 1)
        for row in events:
            self.assertNotIn("국민은행", str(row))
            self.assertNotIn("예금주", str(row))
        # 저장된 값은 정규화된 전화번호뿐이다.
        self.assertEqual(events[0]["target_key"], "phone:01012345678")

    def test_account_report_does_not_store_raw_digits(self):
        self.report([{"type": "account", "value": "110-123-456789"}])
        rows = self.db_rows("scam_reports")
        self.assertEqual(len(rows), 1)
        self.assertNotIn("110123456789", jsonlib.dumps(rows, ensure_ascii=False))
        self.assertIn("*", rows[0]["target_value"])

    def test_single_target_payload_accepted(self):
        response = self.client.post(
            "/api/report-scam",
            json={"type": "domain", "value": "bad-site.xyz"},
            headers={"X-Forwarded-For": "203.0.113.55"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["saved"], 1)

    def test_reporter_cookie_is_set(self):
        response = self.report([{"type": "phone", "value": "010-3333-4444"}])
        self.assertIn("sc_rid", response.headers.get("Set-Cookie", ""))


class CommunityAnalyzeTests(ReportTestBase):
    def test_preview_includes_suspects_and_report_guide(self):
        data = self.analyze().get_json()
        self.assertEqual(data["access"], "preview")
        self.assertTrue(data["suspects"])
        types = {item["type"] for item in data["suspects"]}
        self.assertIn("phone", types)
        guide = data["report_guide"]
        self.assertEqual(len(guide["drafts"]), 3)
        urls = [link["url"] for link in guide["links"]]
        self.assertIn("https://ecrm.police.go.kr", urls)
        self.assertIn("https://spam.kisa.or.kr", urls)
        self.assertIn("https://www.fss.or.kr", urls)
        self.assertIn("외부 기관 사이트에서 본인인증 후", guide["notice"][0])
        self.assertIn("허위 신고", guide["notice"][1])
        self.assertEqual(data["community_reports"]["total_reports"], 0)
        self.assertEqual(data["community_reports"]["badge"], "")
        # 무료 맛보기에서는 잠긴 근거를 신고서에 넣지 않는다.
        self.assertFalse(guide["include_detail"])
        police_body = guide["drafts"][0]["body"]
        self.assertIn("010-****-5678", police_body)
        self.assertNotIn("앱 설치 유도", police_body)

    def test_badge_shows_reported_phone(self):
        self.report([{"type": "phone", "value": "010-1234-5678"}], ip="203.0.113.4")
        visitor = safecheck.app.test_client()
        data = self.analyze(client=visitor).get_json()
        community = data["community_reports"]
        self.assertEqual(community["total_reports"], 1)
        self.assertEqual(community["reporter_total"], 1)
        self.assertIn("세이프체크 이용자 1명이 사기·스미싱으로 제보한 번호/링크입니다", community["badge"])
        self.assertEqual(community["matches"][0]["value_masked"], "010-****-5678")
        phone = next(item for item in data["suspects"] if item["type"] == "phone")
        self.assertEqual(phone["report_count"], 1)

    def test_badge_matches_url_path_and_domain(self):
        self.report([{"type": "url", "value": "http://gove-kr.xyz/login"}], ip="203.0.113.5")
        visitor = safecheck.app.test_client()
        data = self.analyze(client=visitor).get_json()
        self.assertEqual(data["community_reports"]["total_reports"], 1)

        # 다른 경로라도 같은 호스트면 경고 배지가 뜬다.
        other = safecheck.app.test_client()
        data2 = self.analyze(text="http://gove-kr.xyz/other 경로 확인", client=other).get_json()
        self.assertEqual(data2["community_reports"]["total_reports"], 1)

    def test_badge_counts_people_not_targets(self):
        # 한 사람이 번호와 링크를 함께 제보하면 ‘N명’은 1명이어야 한다.
        self.report(
            [
                {"type": "phone", "value": "010-1234-5678"},
                {"type": "url", "value": "http://gove-kr.xyz/login"},
            ],
            ip="203.0.113.8",
        )
        visitor = safecheck.app.test_client()
        data = self.analyze(client=visitor).get_json()
        self.assertEqual(data["community_reports"]["total_reports"], 2)
        self.assertEqual(data["community_reports"]["reporter_total"], 1)
        self.assertIn("이용자 1명", data["community_reports"]["badge"])

    def test_full_report_includes_detail_and_reason(self):
        self.report([{"type": "phone", "value": "010-1234-5678"}], ip="203.0.113.6")
        visitor = safecheck.app.test_client()
        visitor.post(
            "/api/analyze", json={"mode": "smishing", "text": SMISHING_TEXT}
        )  # 무료 맛보기로 쿠키를 받는다
        # 패스 토큰을 직접 서명해 정밀 리포트를 연다.
        token = safecheck.sign_token(safecheck.pass_payload("pass30"))
        response = visitor.post(
            "/api/analyze",
            json={"mode": "smishing", "text": SMISHING_TEXT, "passToken": token},
        )
        data = response.get_json()
        self.assertEqual(data["access"], "full")
        guide = data["report_guide"]
        self.assertTrue(guide["include_detail"])
        body = guide["drafts"][0]["body"]
        self.assertIn("위험도: 위험 91점", body)
        self.assertIn("앱 설치 유도", body)
        self.assertIn("세이프체크 제보 DB: 같은 번호/링크가 1건", body)
        self.assertIn("허위 신고", guide["notice"][1])
        self.assertIn("세이프체크 이용자 1명", data["community_reports"]["badge"])

    def test_report_guide_has_agency_specific_text(self):
        data = self.analyze().get_json()
        drafts = {draft["id"]: draft for draft in data["report_guide"]["drafts"]}
        self.assertIn("경찰청 사이버범죄 신고", drafts["police"]["title"])
        self.assertIn("[스팸·스미싱 신고]", drafts["kisa"]["body"])
        self.assertIn("[보이스피싱·금융사기 신고]", drafts["fss"]["body"])
        for draft in drafts.values():
            self.assertIn("세이프체크", draft["body"])
            self.assertGreater(draft["char_count"], 100)

    def test_guide_without_suspects_still_has_placeholder(self):
        guide = scam_reports.build_report_guide(
            {"level": "safe", "score": 3, "summary": "위험 신호 없음"}, "contract", [], include_detail=False
        )
        self.assertIn("직접 적어 주세요", guide["drafts"][0]["body"])
        self.assertEqual(guide["level_label"], "안전")


if __name__ == "__main__":
    unittest.main()
