"""세이프체크 다국어(KR/EN/JA) 판독·신고 안내·해외 결제 준비 테스트.

실행: python3 -m pytest -q
OpenAI / 페이앱 호출은 tests/test_app.py의 가짜 응답을 그대로 쓴다.
"""

import json as jsonlib
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as safecheck  # noqa: E402
import scam_reports  # noqa: E402
from test_app import AI_RESULT, SafeCheckHelpers  # noqa: E402


def prompt_text(call) -> str:
    """OpenAI 호출에 담긴 프롬프트(텍스트 파트)를 꺼낸다."""
    content = call["messages"][0]["content"]
    return "\n".join(part.get("text", "") for part in content if isinstance(part, dict))


class LanguageHelpers:
    def analyze_lang(self, lang, **payload):
        body = {"mode": "smishing", "text": "등기소 문자입니다 http://gove-kr.xyz", "lang": lang}
        body.update(payload)
        return self.client.post("/api/analyze", json=body)


class NormalizeLangTests(unittest.TestCase):
    def test_language_codes_map_to_supported_set(self):
        self.assertEqual(safecheck.normalize_lang("ko"), "ko")
        self.assertEqual(safecheck.normalize_lang("KR"), "ko")
        self.assertEqual(safecheck.normalize_lang("en-US"), "en")
        self.assertEqual(safecheck.normalize_lang("EN"), "en")
        self.assertEqual(safecheck.normalize_lang("ja-JP"), "ja")
        self.assertEqual(safecheck.normalize_lang("jp"), "ja")
        self.assertEqual(safecheck.normalize_lang(""), "ko")
        self.assertEqual(safecheck.normalize_lang("fr"), "ko")
        self.assertEqual(safecheck.normalize_lang(None), "ko")

    def test_prompt_sets_cover_all_five_modes(self):
        for lang in ("ko", "en", "ja"):
            prompts = safecheck.prompts_for(lang)
            self.assertEqual(set(prompts), set(safecheck.PROMPTS))
            for text in prompts.values():
                self.assertGreater(len(text), 80)


class LocalizedPromptTests(SafeCheckHelpers, LanguageHelpers, unittest.TestCase):
    def test_english_analysis_uses_english_prompt_and_guide(self):
        r = self.analyze_lang("en")
        data = r.get_json()
        self.assertEqual(data["access"], "preview")
        prompt = prompt_text(self.payapp["openai_calls"][-1])
        self.assertIn("smishing and phishing analyst", prompt)
        self.assertIn("FALSE-POSITIVE GUARD", prompt)
        self.assertIn("[Input text]", prompt)
        self.assertNotIn("[입력 텍스트]", prompt)
        drafts = {d["id"]: d for d in data["report_guide"]["drafts"]}
        self.assertEqual(set(drafts), {"ftc", "ic3", "idtheft"})
        self.assertIn("reportfraud.ftc.gov", drafts["ftc"]["url"])
        self.assertIn("ic3.gov", drafts["ic3"]["url"])
        self.assertIn("FTC", drafts["ftc"]["agency"])
        for draft in drafts.values():
            self.assertGreater(draft["char_count"], 100)
            self.assertIn("SafeCheck", draft["body"])
        self.assertEqual(data["report_guide"]["lang"], "en")
        self.assertIn("False reports", " ".join(data["report_guide"]["notice"]))

    def test_japanese_analysis_uses_japanese_prompt_and_guide(self):
        r = self.analyze_lang("ja")
        data = r.get_json()
        prompt = prompt_text(self.payapp["openai_calls"][-1])
        self.assertIn("スミッシング", prompt)
        self.assertIn("[入力テキスト]", prompt)
        drafts = {d["id"]: d for d in data["report_guide"]["drafts"]}
        self.assertEqual(set(drafts), {"npa", "caa", "kokusen"})
        self.assertIn("#9110", drafts["npa"]["body"])
        self.assertIn("188", drafts["caa"]["body"])
        self.assertIn("ヤマト運輸", prompt)
        for draft in drafts.values():
            self.assertGreater(draft["char_count"], 100)

    def test_korean_default_stays_unchanged(self):
        r = self.analyze()
        data = r.get_json()
        prompt = prompt_text(self.payapp["openai_calls"][-1])
        self.assertIn("한국 스미싱·보이스피싱 탐지 전문가", prompt)
        self.assertIn("[입력 텍스트]", prompt)
        drafts = [d["id"] for d in data["report_guide"]["drafts"]]
        self.assertEqual(drafts, ["police", "kisa", "fss"])
        self.assertEqual(data["report_guide"]["lang"], "ko")

    def test_english_model_output_is_returned_untouched(self):
        english = {
            "level": "danger",
            "score": 90,
            "summary": "This is a USPS redelivery scam. The link is not usps.com.",
            "reasons": ["Look-alike domain", "Card details requested"],
            "action": "Do not open the link.",
            "details": {
                "verdict_line": "Likely smishing",
                "items": [{"title": "Link", "detail": "usps-redelivery.top", "severity": "high", "fix": "Delete"}],
                "next_steps": ["Delete the text", "Report to 7726"],
            },
        }
        fake_post, state = None, None
        from test_app import make_post
        fake_post, state = make_post(openai_payload=english)
        patcher = mock.patch.object(safecheck.requests, "post", side_effect=fake_post)
        patcher.start()
        self.addCleanup(patcher.stop)
        data = self.analyze_lang("en").get_json()
        self.assertEqual(data["preview"]["summary"], english["summary"])
        self.assertEqual(data["preview"]["level"], "danger")


class LocalizedMessageTests(SafeCheckHelpers, LanguageHelpers, unittest.TestCase):
    def _trial_used(self):
        self.analyze()  # 첫 무료 맛보기 사용

    def test_payment_required_message_is_localized(self):
        self._trial_used()
        en = self.analyze_lang("en").get_json()
        self.assertEqual(en["code"], "payment_required")
        self.assertIn("summary preview", en["error"])
        ja = self.analyze_lang("ja").get_json()
        self.assertIn("要約プレビュー", ja["error"])

    def test_empty_input_message_is_localized(self):
        r = self.client.post("/api/analyze", json={"lang": "ja", "mode": "contract"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("アップロード", r.get_json()["error"])

    def test_pdf_error_message_is_localized(self):
        r = self.client.post("/api/analyze", json={"lang": "en", "pdf": "not-a-pdf"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("PDF", r.get_json()["error"])
        self.assertNotIn("다시", r.get_json()["error"])

    def test_ai_failure_message_is_localized(self):
        def boom(url, **kwargs):
            raise safecheck.requests.RequestException("timeout")
        patcher = mock.patch.object(safecheck.requests, "post", side_effect=boom)
        patcher.start()
        self.addCleanup(patcher.stop)
        data = self.analyze_lang("en").get_json()
        self.assertIn("Could not reach the AI service", data["error"])


class ReportGuideLanguageTests(unittest.TestCase):
    def test_unknown_language_falls_back_to_korean(self):
        guide = scam_reports.build_report_guide(
            {"level": "safe", "score": 3, "summary": "위험 신호 없음"}, "contract", [], include_detail=False, lang="de"
        )
        self.assertEqual(guide["lang"], "ko")
        self.assertEqual([d["id"] for d in guide["drafts"]], ["police", "kisa", "fss"])

    def test_english_guide_uses_localized_labels(self):
        guide = scam_reports.build_report_guide(
            {"level": "warn", "score": 55, "summary": "Late fee looks odd", "reasons": ["Odd fee"]},
            "official",
            [{"type": "phone", "masked": "+1 202-***-1234"}],
            lang="en",
        )
        self.assertEqual(guide["level_label"], "Caution")
        self.assertEqual(guide["mode_label"], "Impersonated official notice")
        self.assertIn("Suspicious phone number", guide["drafts"][0]["body"])
        self.assertEqual(guide["links"][0]["url"], "https://reportfraud.ftc.gov")

    def test_japanese_guide_body_has_no_korean_labels(self):
        guide = scam_reports.build_report_guide(
            {"level": "danger", "score": 88, "summary": "偽の不在通知", "reasons": ["偽ドメイン"]},
            "smishing",
            [{"type": "url", "masked": "kuroneko-tak.top/abc"}],
            lang="ja",
        )
        body = guide["drafts"][0]["body"]
        self.assertIn("不審なリンク", body)
        self.assertNotIn("의심", body)
        self.assertEqual(guide["links"][0]["short"], "警察庁")


class SuspectExtractionLanguageTests(unittest.TestCase):
    def test_official_domains_mentioned_by_the_model_are_not_reported(self):
        result = {
            "level": "danger",
            "score": 88,
            "summary": "偽の再配達SMSです。正規は kuronekoyamato.co.jp ですが、本文は別ドメインです。",
            "reasons": ["公式は sagawa-exp.co.jp / japanpost.jp / nta.go.jp", "リンクは kuroneko-redelivery.xyz"],
            "action": "リンクを開かない",
            "details": {"items": [], "next_steps": []},
        }
        suspects = scam_reports.extract_suspects("", result)
        values = " ".join(str(s.get("value") or s.get("masked")) for s in suspects)
        self.assertIn("xyz", values)
        for official in ("kuronekoyamato.co.jp", "sagawa-exp.co.jp", "japanpost.jp", "nta.go.jp"):
            self.assertNotIn(official, values)

    def test_us_official_domain_is_not_reported(self):
        result = {
            "level": "warn",
            "score": 60,
            "summary": "Check the notice on irs.gov instead",
            "reasons": ["The link goes to irs-refund.top"],
            "details": {"items": [], "next_steps": []},
        }
        suspects = scam_reports.extract_suspects("", result)
        values = " ".join(str(s.get("value") or s.get("masked")) for s in suspects)
        self.assertIn("irs-refund.top", values)
        self.assertNotIn("irs.gov", values)


class GlobalCheckoutTests(SafeCheckHelpers, unittest.TestCase):
    def test_config_exposes_global_pricing_and_checkout_state(self):
        data = self.client.get("/api/config?lang=en").get_json()
        self.assertEqual(data["lang"], "en")
        self.assertEqual(data["langs"], ["ko", "en", "ja"])
        self.assertEqual(data["globalPricing"]["en"]["currency"], "USD")
        self.assertEqual(data["globalPricing"]["ja"]["currency"], "JPY")
        self.assertFalse(data["globalCheckout"]["configured"])
        self.assertEqual(data["globalCheckout"]["singleUrl"], "")
        self.assertIn("Apple Pay", data["globalComingSoon"])
        # 한국 결제(페이앱) 설정은 그대로다.
        self.assertTrue(data["payappConfigured"])
        self.assertEqual(data["pricing"]["single"]["amount"], 1900)

    def test_checkout_route_reports_coming_soon_until_urls_are_set(self):
        data = self.client.get("/api/global/checkout?lang=en&plan=single").get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["code"], "coming_soon")
        self.assertEqual(
            data["message"],
            "Global card & Apple Pay checkout is opening soon — see the risk score and two-line summary now",
        )
        self.assertTrue(data["freePreview"])

    def test_checkout_route_returns_configured_urls(self):
        with mock.patch.dict(
            os.environ,
            {
                "GLOBAL_CHECKOUT_SINGLE_URL": "https://safecheck.lemonsqueezy.com/checkout/buy/single",
                "GLOBAL_CHECKOUT_PASS_URL": "https://safecheck.lemonsqueezy.com/checkout/buy/pass",
            },
        ):
            single = self.client.get("/api/global/checkout?lang=en&plan=single").get_json()
            self.assertTrue(single["ok"])
            self.assertIn("lemonsqueezy.com", single["url"])
            self.assertEqual(single["pricing"]["single"], 0.99)
            jp = self.client.get("/api/global/checkout?lang=ja&plan=pass30").get_json()
            self.assertIn("pass", jp["url"])
            self.assertEqual(jp["pricing"]["pass"], 790)
            config = self.client.get("/api/config").get_json()
            self.assertTrue(config["globalCheckout"]["configured"])

    def test_korean_language_keeps_payapp_checkout(self):
        r = self.client.get("/api/global/checkout?lang=ko&plan=single")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.get_json()["code"], "ko_uses_payapp")

    def test_unknown_plan_is_rejected(self):
        r = self.client.get("/api/global/checkout?lang=en&plan=free")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.get_json()["code"], "invalid_plan")


class LegalPageTests(SafeCheckHelpers, unittest.TestCase):
    def test_english_legal_pages_carry_business_and_refund_terms(self):
        terms = self.client.get("/terms?lang=en").get_data(as_text=True)
        self.assertIn("Terms of Service", terms)
        self.assertIn("NakedJean Company", terms)
        self.assertIn("155-23-01782", terms)
        self.assertIn("h_yz1314@naver.com", terms)
        self.assertIn("merchant of record", terms)

        refund = self.client.get("/refund?lang=en").get_data(as_text=True)
        self.assertIn("Refund &amp; Cancellation Policy", refund)
        self.assertIn("7 days", refund)
        self.assertIn("14-day right of withdrawal", refund)
        self.assertIn("duplicate charges", refund)

        privacy = self.client.get("/privacy?lang=en").get_data(as_text=True)
        self.assertIn("Privacy Policy", privacy)
        self.assertIn("OpenAI", privacy)

    def test_japanese_and_korean_pages_render(self):
        ja = self.client.get("/refund?lang=ja").get_data(as_text=True)
        self.assertIn("返金", ja)
        self.assertIn("¥790", ja)
        ko = self.client.get("/terms").get_data(as_text=True)
        self.assertIn("이용약관", ko)
        self.assertIn("네이키드진컴퍼니", ko)
        self.assertIn("h_yz1314@naver.com", ko)

    def test_language_is_inferred_from_accept_language(self):
        r = self.client.get("/privacy", headers={"Accept-Language": "ja-JP,ja;q=0.9"})
        self.assertIn("プライバシーポリシー", r.get_data(as_text=True))


class PageLanguageTests(SafeCheckHelpers, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.html = self.client.get("/").get_data(as_text=True)

    def test_language_switch_and_dictionaries_present(self):
        self.assertIn('id="langSwitch"', self.html)
        for code in ("ko", "en", "ja"):
            self.assertIn('data-lang="' + code + '"', self.html)
        self.assertIn("const I18N = {", self.html)
        self.assertIn("sc_lang", self.html)
        self.assertIn("navigator.language", self.html)
        self.assertIn("URLSearchParams(location.search).get('lang')", self.html)

    def test_analysis_payload_and_global_checkout_are_wired(self):
        self.assertIn("lang: state.lang", self.html)
        self.assertIn("/api/global/checkout", self.html)
        self.assertIn("/api/payapp/request", self.html)  # 한국 결제는 그대로
        self.assertIn("data-i18n=\"footer.terms\"", self.html)
        self.assertIn('href="/terms"', self.html)
        self.assertIn('href="/privacy"', self.html)
        self.assertIn('href="/refund"', self.html)

    def test_five_category_tabs_still_render_on_one_row(self):
        for mode in ("smishing", "trade", "realestate", "contract", "official"):
            self.assertIn('data-mode="' + mode + '"', self.html)
        self.assertIn('data-i18n="mode.official"', self.html)

    def test_english_and_japanese_copy_present_in_bundle(self):
        for text in ("Run the AI check", "Full report locked", "Terms of Service", "Apple Pay"):
            self.assertIn(text, self.html)
        for text in ("AIで10秒判定する", "詳細レポートはロック中", "利用規約", "30日パス"):
            self.assertIn(text, self.html)

    def test_sitemap_lists_legal_pages(self):
        sitemap = self.client.get("/sitemap.xml").get_data(as_text=True)
        for path in ("/terms", "/privacy", "/refund"):
            self.assertIn(path, sitemap)


if __name__ == "__main__":
    unittest.main()
