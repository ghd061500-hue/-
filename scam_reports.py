"""세이프체크 자체 사기 제보 DB(scam_reports)와 공식 기관 신고 도우미 문구 생성.

원칙
- 저장하는 것은 **추출된 의심 전화번호·도메인/URL·계좌번호**뿐이다. 문자·서류·대화 원문은
  저장하지 않는다(개인정보·민감서류 보호).
- 전화번호는 숫자만 남겨 정규화하고, 도메인/URL은 소문자 호스트(+경로)로, 계좌번호는
  원문 대신 해시 키 + 마스킹 표기로 보관한다.
- 같은 세션/IP가 같은 대상을 24시간 안에 다시 제보하면 새로 세지 않는다(어뷰징 방지).
- 판독할 때 추출된 값이 DB에 있으면 커뮤니티 제보 건수를 돌려주어 화면 상단 경고 배지로 쓴다.

이 모듈은 Flask에 의존하지 않는다(테스트에서 그대로 호출한다). DB 경로는 호출하는 쪽이 넘긴다.
"""

import hashlib
import re
import threading
from datetime import datetime, timedelta, timezone

import db

KST = timezone(timedelta(hours=9))

TARGET_TYPES = ("phone", "domain", "url", "account")

# 신고 도우미는 판독 언어(ko/en/ja)에 맞춰 기관·문구·양식을 바꾼다.
LANGS = ("ko", "en", "ja")
DEFAULT_LANG = "ko"

REPORT_I18N = {
    "ko": {
        "type_labels": {
            "phone": "의심 전화번호",
            "domain": "의심 도메인",
            "url": "의심 링크",
            "account": "의심 계좌",
        },
        "unknown_target": "의심 값",
        "mode_labels": {
            "smishing": "스미싱·문자 사칭",
            "trade": "중고거래·부업 사기",
            "realestate": "부동산·전월세 계약",
            "contract": "계약서",
            "official": "공문서 사칭",
        },
        "default_mode": "사기·스미싱 의심",
        "level_labels": {"danger": "위험", "warn": "주의", "safe": "안전"},
        "links": (
            {
                "id": "police",
                "short": "경찰청",
                "name": "경찰청 사이버범죄 신고시스템",
                "url": "https://ecrm.police.go.kr",
                "desc": "사이버 사기·스미싱 피해 신고와 상담 (ECRM)",
            },
            {
                "id": "kisa",
                "short": "KISA",
                "name": "KISA 불법스팸대응센터",
                "url": "https://spam.kisa.or.kr",
                "desc": "스팸 문자·스미싱 신고 (국번없이 118)",
            },
            {
                "id": "fss",
                "short": "금감원",
                "name": "금융감독원 보이스피싱 지킴이",
                "url": "https://www.fss.or.kr",
                "desc": "보이스피싱·계좌 사기 신고 (1332)",
            },
        ),
        "notice": (
            "외부 기관 사이트에서 본인인증 후 복사한 내용을 붙여넣어 접수하세요.",
            "허위 신고는 정보통신망법 등에 따라 처벌받을 수 있으니, 실제로 받은 문자·대화·서류와 다른 내용은 지우고 접수하세요.",
        ),
        "footnote": (
            "※ 이 내용은 세이프체크(safecheck-web.onrender.com)의 AI 판독 결과를 바탕으로 자동 작성된 초안입니다. "
            "접수 전 실제 상황과 다른 부분이 없는지 확인해 주세요."
        ),
        "target_placeholder": "  - (문자에 적힌 번호·링크를 직접 적어 주세요)",
        "community": "- 세이프체크 제보 DB: 같은 번호/링크가 {count}건 제보됨\n",
        "detail_placeholder": "  · (정밀 리포트의 항목별 근거를 참고해 보강해 주세요)",
        "action_prefix": "- 권장 조치: ",
    },
    "en": {
        "type_labels": {
            "phone": "Suspicious phone number",
            "domain": "Suspicious domain",
            "url": "Suspicious link",
            "account": "Suspicious bank account",
        },
        "unknown_target": "Suspicious value",
        "mode_labels": {
            "smishing": "Smishing / phishing text",
            "trade": "Marketplace or job scam",
            "realestate": "Rental or lease agreement",
            "contract": "Contract review",
            "official": "Impersonated official notice",
        },
        "default_mode": "Suspected fraud or smishing",
        "level_labels": {"danger": "High risk", "warn": "Caution", "safe": "Low risk"},
        "links": (
            {
                "id": "ftc",
                "short": "FTC",
                "name": "FTC — Report Fraud",
                "url": "https://reportfraud.ftc.gov",
                "desc": "Report fraud, scams and bad business practices to the U.S. Federal Trade Commission",
            },
            {
                "id": "ic3",
                "short": "IC3",
                "name": "FBI IC3 — Internet Crime Complaint Center",
                "url": "https://www.ic3.gov",
                "desc": "File an internet crime complaint with the FBI (IC3)",
            },
            {
                "id": "idtheft",
                "short": "IdentityTheft.gov",
                "name": "IdentityTheft.gov (U.S. FTC)",
                "url": "https://www.identitytheft.gov",
                "desc": "Report identity theft and get a personal recovery plan",
            },
        ),
        "notice": (
            "Open the agency site, complete its verification, and paste this draft into the report form.",
            "False reports can be punished by law. Delete anything that does not match the message, chat or document you actually received.",
        ),
        "footnote": (
            "Note: this draft was generated automatically from a SafeCheck AI check "
            "(safecheck-web.onrender.com). Please confirm it matches your actual situation before submitting."
        ),
        "target_placeholder": "  - (type the phone number or link exactly as it appears in the message)",
        "community": "- SafeCheck community DB: {count} report(s) for the same number/link\n",
        "detail_placeholder": "  · (add the item-by-item findings from your full report)",
        "action_prefix": "- Recommended action: ",
    },
    "ja": {
        "type_labels": {
            "phone": "不審な電話番号",
            "domain": "不審なドメイン",
            "url": "不審なリンク",
            "account": "不審な口座",
        },
        "unknown_target": "不審な値",
        "mode_labels": {
            "smishing": "スミッシング・SMS偽装",
            "trade": "フリマ・副業詐欺",
            "realestate": "不動産・賃貸契約",
            "contract": "契約書",
            "official": "公的書類の偽装",
        },
        "default_mode": "詐欺・スミッシングの疑い",
        "level_labels": {"danger": "危険", "warn": "注意", "safe": "安全"},
        "links": (
            {
                "id": "npa",
                "short": "警察庁",
                "name": "警察庁（サイバー犯罪相談）",
                "url": "https://www.npa.go.jp",
                "desc": "サイバー犯罪の相談・通報（警察相談専用電話 #9110）",
            },
            {
                "id": "caa",
                "short": "消費者庁",
                "name": "消費者庁（消費者ホットライン 188）",
                "url": "https://www.caa.go.jp",
                "desc": "消費生活の相談（局番なしの 188）",
            },
            {
                "id": "kokusen",
                "short": "国民生活センター",
                "name": "国民生活センター（相談・あっせん）",
                "url": "https://www.kokusen.go.jp",
                "desc": "消費生活トラブルの相談と紛争解決のあっせん",
            },
        ),
        "notice": (
            "各機関のサイトで本人確認を行い、コピーした内容を相談・通報フォームに貼り付けてください。",
            "虚偽の通報は法律で罰せられる場合があります。実際に届いたメッセージ・やり取り・書類と違う部分は削除してから送信してください。",
        ),
        "footnote": (
            "※ この文章はセーフチェック（safecheck-web.onrender.com）のAI判定結果をもとに自動で作成した下書きです。"
            "送信前に実際の状況と相違がないか確認してください。"
        ),
        "target_placeholder": "  - （メッセージに書かれた電話番号・リンクをそのまま記入してください）",
        "community": "- セーフチェックの報告DB：同じ番号・リンクが {count} 件報告されています\n",
        "detail_placeholder": "  · （精密レポートの項目別の根拠を参照して補足してください）",
        "action_prefix": "- 推奨する対応: ",
    },
}

# 예전 이름들(다른 모듈·테스트가 참조)은 한국어 기본값으로 그대로 노출한다.
TYPE_LABELS = REPORT_I18N["ko"]["type_labels"]
MODE_LABELS = REPORT_I18N["ko"]["mode_labels"]
OFFICIAL_LINKS = REPORT_I18N["ko"]["links"]
REPORT_NOTICE = REPORT_I18N["ko"]["notice"]
DRAFT_FOOTNOTE = REPORT_I18N["ko"]["footnote"]


def normalize_lang(value) -> str:
    """판독 언어를 ko/en/ja 중 하나로 맞춘다(모르면 한국어)."""
    key = str(value or "").strip().lower().replace("_", "-")
    if key in ("kr", "ko-kr", "korean", "한국어"):
        key = "ko"
    elif key in ("en-us", "en-gb", "english"):
        key = "en"
    elif key in ("jp", "ja-jp", "japanese", "日本語"):
        key = "ja"
    return key if key in REPORT_I18N else DEFAULT_LANG


def lang_text(lang, key):
    """선택한 언어(없으면 한국어)의 문구를 꺼낸다."""
    table = REPORT_I18N.get(normalize_lang(lang)) or REPORT_I18N[DEFAULT_LANG]
    return table[key]


# ---------------------------------------------------------------- 정규화
_PHONE_RE = re.compile(
    r"(?<![\d])(?:\+?82[-\s.]?)?(?:0?1[016789]|0?2|0[3-6]\d|0?70|0?60)"
    r"[-\s.]?\d{3,4}[-\s.]?\d{4}(?![\d])"
)

_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
_URL_TAIL_RE = re.compile(r"[.,;:!?)\]}>\"'…]+$")

_DOMAIN_RE = re.compile(
    r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])",
    re.IGNORECASE,
)

_BANK_WORDS = (
    "계좌|입금|송금|이체|농협|국민|신한|우리|하나|기업|IBK|카카오뱅크|토스뱅크|케이뱅크|"
    "우체국|새마을|수협|부산|대구|경남|광주|전북|제주|SC제일|씨티"
)
_ACCOUNT_RE = re.compile(r"(?:" + _BANK_WORDS + r")[^\d\n]{0,20}(\d[\d\-\s]{7,22}\d)")

# 판독 결과에 흔히 섞이는 안전한 도메인 — 제보 대상에서 뺀다.
# 특히 AI가 "공식 도메인은 X입니다"라고 비교 설명할 때 그 정품 도메인이 제보 대상으로
# 잘못 올라가지 않도록, 프롬프트에서 언급하는 주요 기관·브랜드 도메인을 함께 둔다.
SAFE_DOMAINS = (
    "police.go.kr",
    "kisa.or.kr",
    "fss.or.kr",
    "gov.kr",
    "gov24.go.kr",
    "hometax.go.kr",
    "iros.go.kr",
    "law.go.kr",
    "ftc.go.kr",
    "onrender.com",
    "gmail.com",
    "naver.com",
    "google.com",
    # 한국 기관·브랜드
    "ecrm.police.go.kr",
    "spam.kisa.or.kr",
    "nts.go.kr",
    "nhis.or.kr",
    "nps.or.kr",
    "daum.net",
    "kakao.com",
    "toss.im",
    "karrotmarket.com",
    "bunjang.co.kr",
    "npay.naver.com",
    # 미국·영국·호주 기관
    "irs.gov",
    "ssa.gov",
    "usps.com",
    "usps.gov",
    "ups.com",
    "fedex.com",
    "dhl.com",
    "ftc.gov",
    "ic3.gov",
    "identitytheft.gov",
    "usa.gov",
    "consumerfinance.gov",
    "uscis.gov",
    # 일본 기관·브랜드
    "npa.go.jp",
    "caa.go.jp",
    "kokusen.go.jp",
    "nta.go.jp",
    "mhlw.go.jp",
    "soumu.go.jp",
    "kuronekoyamato.co.jp",
    "sagawa-exp.co.jp",
    "japanpost.jp",
    "mercari.com",
    "rakuten.co.jp",
    "amazon.co.jp",
    "ntt.com",
    # 글로벌 마켓·결제·플랫폼
    "amazon.com",
    "apple.com",
    "paypal.com",
    "ebay.com",
    "etsy.com",
    "offerup.com",
    "craigslist.org",
    "facebook.com",
    "instagram.com",
    "discord.com",
    "telegram.org",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "venmo.com",
    "cash.app",
    "zellepay.com",
    "microsoft.com",
    "docusign.com",
)

# .gov(미국)·.go.jp(일본)·.mil 처럼 정부 최상위 도메인은 접미사로 통째로 안전 처리한다.
SAFE_TLDS = (".gov", ".go.jp", ".lg.jp", ".mil", ".gov.uk", ".gov.au", ".gc.ca")

# 확장자처럼 보이는 토큰은 도메인으로 잡지 않는다.
_FILE_TLDS = {
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "pdf", "txt", "csv", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "hwp", "hwpx", "zip", "apk", "exe", "jsp", "php", "html",
    "htm", "mp4", "mp3", "json", "xml",
}


def normalize_mode(mode) -> str:
    key = str(mode or "").strip().lower()
    return key if key in MODE_LABELS else ""


def _is_phone_digits(digits: str) -> bool:
    if re.fullmatch(r"01[016789]\d{8}", digits):  # 010-1234-5678 (11)
        return True
    if re.fullmatch(r"01[016789]\d{7}", digits):  # 011-123-4567 (10)
        return True
    if re.fullmatch(r"02\d{7}", digits):  # 02-123-4567
        return True
    if re.fullmatch(r"02\d{8}", digits):  # 02-1234-5678
        return True
    if re.fullmatch(r"0[3-6]\d{7}", digits):
        return True
    if re.fullmatch(r"0[3-6]\d{8}", digits):
        return True
    if re.fullmatch(r"0[67]0\d{8}", digits):  # 070-1234-5678 / 060
        return True
    if re.fullmatch(r"1[5-8]\d{6}", digits):  # 1588-1234 / 1899-1234
        return True
    return False


def normalize_phone(raw) -> str:
    """전화번호 → 숫자만 남긴 국내 표기(01012345678). 전화번호가 아니면 빈 문자열."""
    digits = re.sub(r"\D", "", str(raw or ""))
    if not digits:
        return ""
    if digits.startswith("82") and len(digits) >= 11:
        digits = "0" + digits[2:]
    elif not digits.startswith("0") and len(digits) in (9, 10) and digits[:2] in (
        "10", "11", "16", "17", "18", "19",
    ):
        digits = "0" + digits
    elif not digits.startswith("0") and digits.startswith(("15", "16", "17", "18")):
        digits = digits  # 대표번호(1588-1234)는 0으로 시작하지 않는다
    return digits if _is_phone_digits(digits) else ""


def normalize_domain(raw) -> str:
    """도메인/URL/이메일 문자열 → 소문자 호스트(www. 제거). 도메인이 아니면 빈 문자열."""
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = text.split("@")[-1]
    text = text.split("#")[0].split("?")[0].split("/")[0]
    text = text.split(":")[0]
    text = text.strip(".")
    text = re.sub(r"^www\.", "", text)
    if "." not in text or not re.fullmatch(r"[a-z0-9.-]+", text):
        return ""
    if ".." in text or text.startswith("-") or text.endswith("-"):
        return ""
    tld = text.rsplit(".", 1)[-1]
    if not tld.isalpha() or len(tld) < 2:
        return ""
    if tld in _FILE_TLDS:
        return ""
    labels = text.split(".")
    if any(not label for label in labels):
        return ""
    # 숫자만으로 된 최상위 라벨(예: 192.168.0.1)은 도메인으로 보지 않는다.
    if tld.isdigit():
        return ""
    return text


def is_safe_host(host: str) -> bool:
    host = str(host or "").lower()
    if not host:
        return True
    for safe in SAFE_DOMAINS:
        if host == safe or host.endswith("." + safe):
            return True
    for tld in SAFE_TLDS:
        if host == tld.lstrip(".") or host.endswith(tld):
            return True
    return False


def normalize_url(raw):
    """http(s) URL → {host, path, key}. path가 비면 None(도메인으로만 쓴다)."""
    text = str(raw or "").strip()
    if not re.match(r"^https?://", text, re.IGNORECASE):
        return None
    body = re.sub(r"^https?://", "", text, flags=re.IGNORECASE)
    body = body.split("#")[0]
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    host_raw, _, rest = body.partition("/")
    host = normalize_domain(host_raw)
    if not host:
        return None
    path = "/" + rest if rest else ""
    path = re.sub(r"/{2,}", "/", path.strip())
    path = path.rstrip("/").lower()
    if not path:
        return {"host": host, "path": "", "key": host, "query": query}
    return {"host": host, "path": path, "key": host + path, "query": query}


def normalize_account(raw) -> str:
    """계좌번호 → 숫자만. 계좌로 보기 어려우면(10~16자리 아님·전화번호) 빈 문자열."""
    digits = re.sub(r"\D", "", str(raw or ""))
    if not (10 <= len(digits) <= 16):
        return ""
    if _is_phone_digits(digits):
        return ""
    return digits


def _account_hash(digits: str) -> str:
    """계좌번호 원문은 저장하지 않는다 — 대조용 해시 키만 남긴다."""
    return hashlib.sha256(("safecheck-account:" + digits).encode("utf-8")).hexdigest()[:24]


def normalize_target(target_type, value):
    """{type, value} → {type, key, value, host, masked} 또는 None."""
    ttype = str(target_type or "").strip().lower()
    if ttype not in TARGET_TYPES:
        return None
    raw = str(value or "").strip()
    if not raw:
        return None
    if ttype == "phone":
        digits = normalize_phone(raw)
        if not digits:
            return None
        return {"type": "phone", "key": "phone:" + digits, "value": digits,
                "host": "", "masked": mask_phone(digits)}
    if ttype == "account":
        digits = normalize_account(raw)
        if not digits:
            return None
        # value는 화면(제보 버튼)이 그대로 되돌려 보낼 수 있게 두고, DB에는 해시 키와 마스킹 값만 남긴다.
        return {"type": "account", "key": "account:" + _account_hash(digits), "value": digits,
                "host": "", "masked": "-".join([
                    digits[:3], "*" * 4, digits[-4:],
                ])}
    if ttype == "domain":
        host = normalize_domain(raw)
        if not host or is_safe_host(host):
            return None
        return {"type": "domain", "key": "domain:" + host, "value": host,
                "host": host, "masked": mask_host(host)}
    # url
    if re.match(r"^https?://", raw, re.IGNORECASE):
        info = normalize_url(raw)
        if not info or is_safe_host(info["host"]):
            return None
        return {"type": "url", "key": "url:" + info["key"], "value": info["key"],
                "host": info["host"], "masked": mask_host(info["host"]) + ("/…" if info["path"] else "")}
    host = normalize_domain(raw)
    if not host or is_safe_host(host):
        return None
    return {"type": "domain", "key": "domain:" + host, "value": host,
            "host": host, "masked": mask_host(host)}


def mask_phone(digits: str) -> str:
    d = str(digits or "")
    if d.startswith("02"):
        if len(d) == 10:
            return f"02-****-{d[-4:]}"
        if len(d) == 9:
            return f"02-***-{d[-4:]}"
    if len(d) == 11:
        return f"{d[:3]}-****-{d[-4:]}"
    if len(d) == 10:
        return f"{d[:3]}-***-{d[-4:]}"
    if len(d) == 9:
        return f"{d[:2]}-***-{d[-4:]}"
    if len(d) == 8:
        return f"{d[:4]}-****"
    if len(d) > 4:
        return f"{d[:3]}****{d[-2:]}"
    return "****"


def mask_host(host: str) -> str:
    host = str(host or "")
    parts = host.split(".")
    if len(parts) < 2:
        return host[:2] + "***" if host else ""
    label = parts[0]
    if len(label) <= 3:
        masked = label[:1] + "*" * max(3, len(label))
    else:
        masked = label[:3] + "*" * min(6, max(3, len(label) - 3))
    return ".".join([masked] + parts[1:])


# ---------------------------------------------------------------- 추출
def _result_strings(result) -> list:
    """AI 판독 결과에서 문자열만 뽑아낸다(요약·근거·항목·다음 단계)."""
    out = []
    if not isinstance(result, dict):
        return out
    for key in ("summary", "action"):
        value = result.get(key)
        if isinstance(value, str) and value.strip():
            out.append(value)
    for item in result.get("reasons") or []:
        if isinstance(item, str) and item.strip():
            out.append(item)
    details = result.get("details")
    if isinstance(details, dict):
        verdict = details.get("verdict_line")
        if isinstance(verdict, str) and verdict.strip():
            out.append(verdict)
        for item in details.get("items") or []:
            if isinstance(item, dict):
                for key in ("title", "detail", "fix"):
                    value = item.get(key)
                    if isinstance(value, str) and value.strip():
                        out.append(value)
        for step in details.get("next_steps") or []:
            if isinstance(step, str) and step.strip():
                out.append(step)
    return out


def extract_suspects(text, result=None, limit: int = 6) -> list:
    """입력 텍스트와 AI 판독 결과에서 의심 전화번호·링크·도메인·계좌를 뽑는다.

    같은 호스트의 URL이 있으면 짧은 도메인 표기는 중복으로 보고 넣지 않는다.
    """
    chunks = []
    if isinstance(text, str) and text.strip():
        # 붙여넣은 글이 아주 길어도 추출 시간이 늘어나지 않게 앞부분만 본다.
        chunks.append(text[:20000])
    chunks.extend(_result_strings(result))

    found = {}
    hosts_from_urls = set()

    for chunk in chunks:
        for match in _URL_RE.finditer(chunk):
            raw = _URL_TAIL_RE.sub("", match.group(0))
            info = normalize_url(raw)
            if not info:
                continue
            hosts_from_urls.add(info["host"])
            if is_safe_host(info["host"]):
                continue
            target = normalize_target("url", raw)
            if target and target["key"] not in found:
                found[target["key"]] = {**target, "label": TYPE_LABELS["url"]}

        for match in _DOMAIN_RE.finditer(chunk):
            host = normalize_domain(match.group(1))
            if not host or is_safe_host(host) or host in hosts_from_urls:
                continue
            target = normalize_target("domain", host)
            if target and target["key"] not in found:
                found[target["key"]] = {**target, "label": TYPE_LABELS["domain"]}

        for match in _PHONE_RE.finditer(chunk):
            digits = normalize_phone(match.group(0))
            if not digits:
                continue
            key = "phone:" + digits
            if key not in found:
                found[key] = {"type": "phone", "key": key, "value": digits, "host": "",
                              "masked": mask_phone(digits), "label": TYPE_LABELS["phone"]}

        for match in _ACCOUNT_RE.finditer(chunk):
            digits = normalize_account(match.group(1))
            if not digits:
                continue
            target = normalize_target("account", digits)
            if target and target["key"] not in found:
                found[target["key"]] = {**target, "label": TYPE_LABELS["account"]}

    order = {"phone": 0, "url": 1, "domain": 2, "account": 3}
    # 같은 호스트는 경로가 붙은 URL을 우선한다(짧은 도메인 표기는 중복).
    by_host = {}
    others = []
    for item in found.values():
        if item["type"] in ("url", "domain"):
            current = by_host.get(item["host"])
            if current is None or len(item["key"]) > len(current["key"]):
                by_host[item["host"]] = item
        else:
            others.append(item)
    items = sorted(others + list(by_host.values()), key=lambda it: (order.get(it["type"], 9), it["key"]))

    suspects = []
    for item in items:
        suspects.append({
            "type": item["type"],
            "value": item["value"],
            "masked": item["masked"],
            "label": item["label"],
        })
        if len(suspects) >= max(1, int(limit)):
            break
    return suspects


# ---------------------------------------------------------------- DB
_SCHEMA = """
CREATE TABLE IF NOT EXISTS scam_reports (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    target_key        TEXT NOT NULL,
    target_type       TEXT NOT NULL,
    target_value      TEXT NOT NULL,
    host              TEXT NOT NULL DEFAULT '',
    mode              TEXT NOT NULL DEFAULT '',
    report_count      INTEGER NOT NULL DEFAULT 0,
    reporter_count    INTEGER NOT NULL DEFAULT 0,
    first_reported_at TEXT NOT NULL,
    last_reported_at  TEXT NOT NULL,
    UNIQUE(target_key, mode)
);
CREATE TABLE IF NOT EXISTS scam_report_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target_key    TEXT NOT NULL,
    host          TEXT NOT NULL DEFAULT '',
    mode          TEXT NOT NULL DEFAULT '',
    reporter_hash TEXT NOT NULL,
    ip_hash       TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scam_events_key ON scam_report_events(target_key, created_at);
CREATE INDEX IF NOT EXISTS idx_scam_events_host ON scam_report_events(host, created_at);
CREATE INDEX IF NOT EXISTS idx_scam_events_ip ON scam_report_events(ip_hash, created_at);
"""

_LOCK = threading.Lock()
_SCHEMA_LOCK = threading.Lock()
_READY = set()

DEDUPE_WINDOW_HOURS = 24
IP_DEDUPE_WINDOW_HOURS = 1
HOURLY_LIMIT = 20
MAX_TARGETS_PER_REQUEST = 5


class ReportError(Exception):
    """제보 요청 자체를 거절해야 할 때(입력 오류·어뷰징 의심)."""

    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _connect(path: str):
    """SQLite(파일) 또는 PostgreSQL(Neon) 연결. `path`는 SQLite일 때만 쓴다."""
    conn = db.connect(path)
    key = db.backend_key(path)
    if key not in _READY:
        with _SCHEMA_LOCK:
            if key not in _READY:
                try:
                    conn.executescript(_SCHEMA)
                    conn.commit()
                except Exception:
                    # 여러 워커가 동시에 처음 붙으면 테이블 생성이 겹질 수 있다.
                    try:
                        conn.rollback()
                        if not db.table_columns(conn, "scam_reports"):
                            raise
                        conn.commit()
                    except Exception:
                        raise
                _READY.add(key)
    return conn


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


def _upsert_report_sql() -> str:
    """제보 1건 누적 SQL. 집계 행이 없으면 만들고, 있으면 카운트를 올린다.

    PostgreSQL은 ON CONFLICT DO UPDATE 안에서 대상 테이블과 `excluded`가 함께 보여
    비한정 열 참조(`report_count`)가 모호하다(42702) → 값 쪽은 테이블 이름을 붙인다.
    다만 SET 대상 열에는 접두사를 붙일 수 없다("SET target columns cannot be qualified").
    SQLite는 반대로 테이블 접두사가 붙은 참조를 해석하지 못하므로 백엔드별로 문장을 나눠 만든다.
    """
    ref = "scam_reports." if db.is_postgres() else ""
    return (
        "INSERT INTO scam_reports (target_key, target_type, target_value, host, mode,"
        " report_count, reporter_count, first_reported_at, last_reported_at)"
        " VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)"
        " ON CONFLICT(target_key, mode) DO UPDATE SET"
        f"   report_count = {ref}report_count + 1,"
        f"   reporter_count = {ref}reporter_count + excluded.reporter_count,"
        f"   last_reported_at = excluded.last_reported_at"
    )


def submit_reports(path: str, targets, mode: str = "", reporter_hash: str = "",
                   ip_hash: str = "", now=None) -> dict:
    """제보 저장. target 하나하나의 결과를 돌려주고, 요청 전체 문제는 ReportError로 알린다."""
    if not isinstance(targets, (list, tuple)) or not targets:
        raise ReportError("no_targets", "제보할 의심 번호나 링크를 찾지 못했어요.")
    if len(targets) > MAX_TARGETS_PER_REQUEST:
        raise ReportError(
            "too_many_targets",
            f"한 번에 {MAX_TARGETS_PER_REQUEST}개까지만 제보할 수 있어요.",
        )
    normalized = []
    for item in targets:
        if isinstance(item, str):
            guessed = normalize_target("domain", item) or normalize_target("phone", item)
            if guessed:
                normalized.append(guessed)
            continue
        if not isinstance(item, dict):
            continue
        target = normalize_target(item.get("type"), item.get("value"))
        if target:
            normalized.append(target)
    if not normalized:
        raise ReportError("invalid_target", "제보할 수 있는 형식의 번호·링크·계좌가 아니에요.")

    mode_key = normalize_mode(mode)
    reporter_hash = str(reporter_hash or "")
    ip_hash = str(ip_hash or "")
    moment = now or _now()
    now_iso = _iso(moment)
    hourly_cutoff = _iso(moment - timedelta(hours=1))
    dedupe_cutoff = _iso(moment - timedelta(hours=DEDUPE_WINDOW_HOURS))
    ip_cutoff = _iso(moment - timedelta(hours=IP_DEDUPE_WINDOW_HOURS))

    results = []
    with _LOCK:
        conn = _connect(path)
        try:
            recent = conn.execute(
                "SELECT COUNT(*) AS c FROM scam_report_events WHERE ip_hash = ? AND created_at >= ?",
                (ip_hash, hourly_cutoff),
            ).fetchone()
            if int(recent["c"] or 0) >= HOURLY_LIMIT:
                raise ReportError(
                    "rate_limited",
                    "제보가 너무 많아요. 잠시 뒤 다시 시도해 주세요.",
                    429,
                )

            for target in normalized:
                key = target["key"]
                host = target["host"]
                duplicate = False
                if reporter_hash:
                    row = conn.execute(
                        "SELECT 1 FROM scam_report_events WHERE target_key = ? AND reporter_hash = ?"
                        " AND created_at >= ? LIMIT 1",
                        (key, reporter_hash, dedupe_cutoff),
                    ).fetchone()
                    duplicate = row is not None
                if not duplicate:
                    row = conn.execute(
                        "SELECT 1 FROM scam_report_events WHERE target_key = ? AND ip_hash = ?"
                        " AND created_at >= ? LIMIT 1",
                        (key, ip_hash, ip_cutoff),
                    ).fetchone()
                    duplicate = row is not None

                if duplicate:
                    aggregate = conn.execute(
                        "SELECT report_count, reporter_count FROM scam_reports WHERE target_key = ?",
                        (key,),
                    ).fetchall()
                    results.append({
                        "type": target["type"],
                        "masked": target["masked"],
                        "already": True,
                        "report_count": sum(int(r["report_count"] or 0) for r in aggregate),
                    })
                    continue

                known_reporter = conn.execute(
                    "SELECT 1 FROM scam_report_events WHERE target_key = ? AND reporter_hash = ? LIMIT 1",
                    (key, reporter_hash),
                ).fetchone()
                conn.execute(
                    "INSERT INTO scam_report_events (target_key, host, mode, reporter_hash, ip_hash, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (key, host, mode_key, reporter_hash, ip_hash, now_iso),
                )
                conn.execute(
                    _upsert_report_sql(),
                    (
                        key,
                        target["type"],
                        target["masked"] if target["type"] == "account" else target["value"],
                        host,
                        mode_key,
                        0 if known_reporter else 1,
                        now_iso,
                        now_iso,
                    ),
                )
                row = conn.execute(
                    "SELECT SUM(report_count) AS total FROM scam_reports WHERE target_key = ?",
                    (key,),
                ).fetchone()
                results.append({
                    "type": target["type"],
                    "masked": target["masked"],
                    "already": False,
                    "report_count": int(row["total"] or 0),
                })
            conn.commit()
        finally:
            conn.close()

    saved = [r for r in results if not r["already"]]
    return {
        "saved": len(saved),
        "duplicates": len(results) - len(saved),
        "targets": results,
    }


def _counts_for(conn, where_sql: str, params) -> dict:
    row = conn.execute(
        "SELECT COUNT(*) AS reports, COUNT(DISTINCT reporter_hash) AS reporters,"
        " MAX(created_at) AS last_at FROM scam_report_events WHERE " + where_sql,
        params,
    ).fetchone()
    reports = int(row["reports"] or 0)
    reporters = int(row["reporters"] or 0)
    return {
        "report_count": reports,
        "reporter_count": reporters,
        "last_reported_at": row["last_at"] or "",
    }


def _target_from_key(key):
    """DB 키(‘phone:010…’)에서 최소 정보를 복원한다(계좌처럼 원문을 보관하지 않는 값 대조용)."""
    text = str(key or "")
    if text.startswith("phone:"):
        digits = text[6:]
        return {"type": "phone", "key": text, "value": digits,
                "host": "", "masked": mask_phone(digits)}
    if text.startswith("account:"):
        return {"type": "account", "key": text, "value": "", "host": "", "masked": "계좌번호"}
    if text.startswith("domain:"):
        host = text[7:]
        return {"type": "domain", "key": text, "value": host, "host": host,
                "masked": mask_host(host)}
    if text.startswith("url:"):
        rest = text[4:]
        host = rest.split("/")[0]
        return {"type": "url", "key": text, "value": rest, "host": host,
                "masked": mask_host(host)}
    return None


def _suspect_target(suspect):
    """suspect(dict) → 정규화된 target. 값이 마스킹돼 있어도 key가 있으면 그것으로 대조한다."""
    if not isinstance(suspect, dict):
        return None
    target = normalize_target(suspect.get("type"), suspect.get("value"))
    if target:
        return target
    return _target_from_key(suspect.get("key"))


def lookup_community(path: str, suspects) -> dict:
    """추출된 의심 값들이 DB에 있는지 조회한다. 응답은 화면 배지·제보 버튼용."""
    empty = {
        "total_reports": 0,
        "reporter_total": 0,
        "last_reported_at": "",
        "matches": [],
        "badge": "",
    }
    if not suspects:
        return empty
    matches = []
    seen = set()
    keys = []
    hosts = []
    with _LOCK:
        conn = _connect(path)
        try:
            for suspect in suspects:
                target = _suspect_target(suspect)
                if not target or target["key"] in seen:
                    continue
                seen.add(target["key"])
                if target["type"] in ("url", "domain"):
                    counts = _counts_for(conn, "host = ?", ((target["host"] or ""),))
                else:
                    counts = _counts_for(conn, "target_key = ?", (target["key"],))
                if not counts["report_count"]:
                    continue
                keys.append(target["key"])
                if target["host"]:
                    hosts.append(target["host"])
                modes = [
                    row["mode"]
                    for row in conn.execute(
                        "SELECT DISTINCT mode FROM scam_reports WHERE"
                        + (" host = ? AND target_type IN ('domain','url')" if target["host"] else " target_key = ?"),
                        ((target["host"] or "",) if target["host"] else (target["key"],)),
                    )
                    if row["mode"]
                ]
                matches.append({
                    "type": target["type"],
                    "value_masked": target["masked"],
                    "value_key": target["key"],
                    "report_count": counts["report_count"],
                    "reporter_count": counts["reporter_count"],
                    "last_reported_at": counts["last_reported_at"],
                    "modes": modes,
                })
            # 배지의 ‘N명’은 매칭된 대상 전체를 합친 실제 인원수(같은 사람이 여러 대상을 제보해도 1명).
            reporters = 0
            if keys or hosts:
                clauses = []
                params = []
                if keys:
                    clauses.append("target_key IN (" + ",".join("?" * len(keys)) + ")")
                    params.extend(keys)
                if hosts:
                    clauses.append("host IN (" + ",".join("?" * len(hosts)) + ")")
                    params.extend(hosts)
                row = conn.execute(
                    "SELECT COUNT(DISTINCT reporter_hash) AS r FROM scam_report_events WHERE "
                    + " OR ".join(clauses),
                    params,
                ).fetchone()
                reporters = int(row["r"] or 0)
        finally:
            conn.close()

    if not matches:
        return empty
    total = sum(m["report_count"] for m in matches)
    last_at = max((m["last_reported_at"] for m in matches), default="")
    people = max(reporters, 1)
    return {
        "total_reports": total,
        "reporter_total": reporters,
        "last_reported_at": last_at,
        "matches": matches,
        "badge": f"⚠️ 세이프체크 이용자 {people}명이 사기·스미싱으로 제보한 번호/링크입니다",
    }


def attach_community(suspects, community) -> list:
    """suspects 각 항목에 자기 제보 건수를 붙여 화면에서 바로 보여 줄 수 있게 한다."""
    by_key = {m["value_key"]: m for m in (community or {}).get("matches") or []}
    enriched = []
    for suspect in suspects or []:
        item = dict(suspect)
        target = _suspect_target(item)
        if target:
            match = by_key.get(target["key"])
            # URL 제보는 호스트 단위로도 잡히므로 호스트로 한 번 더 찾는다.
            if not match and target.get("host"):
                for m in (community or {}).get("matches") or []:
                    if m["value_key"] in ("domain:" + target["host"], "url:" + target["host"]):
                        match = m
                        break
        if match:
            item["report_count"] = match["report_count"]
            item["reporter_count"] = match["reporter_count"]
        enriched.append(item)
    return enriched


# ---------------------------------------------------------------- 신고 도우미
def _kst_label(moment=None) -> str:
    moment = moment or datetime.now(KST)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(KST).strftime("%Y-%m-%d %H:%M")


def _lines(values, prefix="  · ", limit=4) -> list:
    out = []
    for value in list(values or [])[:limit]:
        text = re.sub(r"\s+", " ", str(value)).strip()
        if text:
            out.append(prefix + text)
    return out


def build_report_guide(result, mode: str = "", suspects=None, include_detail: bool = True,
                       community=None, now=None, lang: str = "ko") -> dict:
    """AI 판독 결과를 해당 언어권 공식 기관 양식에 붙여넣을 신고 요약문으로 만든다.

    ko: 경찰청(ECRM)·KISA·금감원, en: FTC·IC3·IdentityTheft.gov, ja: 警察庁(#9110)・消費者庁(188)・国民生活センター.
    """
    lang_key = normalize_lang(lang)
    table = REPORT_I18N[lang_key]
    type_labels = table["type_labels"]
    mode_labels = table["mode_labels"]
    result = result if isinstance(result, dict) else {}
    suspects = list(suspects or [])
    mode_key = normalize_mode(mode)
    level = result.get("level") if result.get("level") in ("danger", "warn", "safe") else "warn"
    level_label = table["level_labels"].get(level) or table["level_labels"]["warn"]
    try:
        score = max(0, min(100, int(result.get("score") or 0)))
    except (TypeError, ValueError):
        score = 0
    summary = re.sub(r"\s+", " ", str(result.get("summary") or "")).strip()
    reasons = result.get("reasons") or []
    action = re.sub(r"\s+", " ", str(result.get("action") or "")).strip()
    details = result.get("details") if isinstance(result.get("details"), dict) else {}
    items = details.get("items") or []
    checked_at = _kst_label(now)
    mode_label = mode_labels.get(mode_key) or table["default_mode"]

    target_lines = []
    account_lines = []
    for suspect in suspects:
        if not isinstance(suspect, dict):
            continue
        label = type_labels.get(suspect.get("type")) or suspect.get("label") or table["unknown_target"]
        line = f"  - {label}: {suspect.get('masked') or suspect.get('value')}"
        target_lines.append(line)
        if suspect.get("type") == "account":
            account_lines.append(line)
    target_block = "\n".join(target_lines) if target_lines else table["target_placeholder"]

    community_line = ""
    if community and community.get("total_reports"):
        community_line = table["community"].format(count=community["total_reports"])

    detail_lines = []
    if include_detail:
        detail_lines = _lines(reasons, "  · ", 4)
        for item in items[:3]:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "").strip()
            detail = re.sub(r"\s+", " ", str(item.get("detail") or "")).strip()
            if title or detail:
                detail_lines.append(f"  · {title}: {detail}"[:160])
    detail_block = "\n".join(detail_lines) if detail_lines else table["detail_placeholder"]
    action_block = (
        table["action_prefix"] + action + "\n" if (include_detail and action) else ""
    )
    no_summary = {"ko": "(요약 없음)", "en": "(no summary)", "ja": "(要約なし)"}[lang_key]

    if lang_key == "en":
        drafts = _drafts_en(
            table, mode_label, checked_at, target_block, account_lines, community_line,
            level_label, score, summary or no_summary, detail_block, action_block,
        )
    elif lang_key == "ja":
        drafts = _drafts_ja(
            table, mode_label, checked_at, target_block, account_lines, community_line,
            level_label, score, summary or no_summary, detail_block, action_block,
        )
    else:
        drafts = _drafts_ko(
            table, mode_key, mode_label, checked_at, target_block, account_lines, community_line,
            level_label, score, summary, detail_block, action_block,
        )

    for draft in drafts:
        draft["char_count"] = len(draft["body"])

    links = [dict(link) for link in table["links"]]
    return {
        "generated_at": checked_at,
        "lang": lang_key,
        "mode": mode_key,
        "mode_label": mode_label,
        "level": level,
        "level_label": level_label,
        "score": score,
        "include_detail": bool(include_detail),
        "drafts": drafts,
        "links": links,
        "notice": list(table["notice"]),
    }


def _drafts_ko(table, mode_key, mode_label, checked_at, target_block, account_lines,
               community_line, level_label, score, summary, detail_block, action_block) -> list:
    footnote = table["footnote"]
    links = table["links"]
    police_body = (
        "[신고 내용]\n"
        f"- 신고 유형: {mode_label} 신고\n"
        f"- 확인 일시: {checked_at} (세이프체크 AI 판독)\n"
        f"- 의심 대상:\n{target_block}\n"
        "- 피해 여부: 아직 송금·결제·앱 설치 등 피해 없음 (피해가 있다면 금액·시간을 적어 주세요)\n"
        f"{community_line}\n"
        "[세이프체크 AI 판독 결과]\n"
        f"- 위험도: {level_label} {score}점 / 100\n"
        f"- 요약: {summary or '(요약 없음)'}\n"
        "- 주요 근거:\n"
        f"{detail_block}\n"
        f"{action_block}\n"
        "[첨부]\n"
        "- 문제가 된 문자·대화·서류 화면 캡처\n"
        "\n" + footnote
    )

    kisa_body = (
        "[스팸·스미싱 신고]\n"
        f"- 신고 유형: {mode_label}\n"
        f"- 수신 확인 일시: {checked_at}\n"
        f"- 발신번호·링크:\n{target_block}\n"
        "- 문자 내용(요약):\n"
        f"  {summary or '(문자 원문을 붙여넣어 주세요)'}\n"
        "- 위험하다고 판단한 이유:\n"
        f"{detail_block}\n"
        "\n" + footnote
    )

    fss_body = (
        "[보이스피싱·금융사기 신고]\n"
        f"- 신고 유형: {mode_label}\n"
        f"- 확인 일시: {checked_at}\n"
        "- 의심 대상:\n"
        f"{chr(10).join(account_lines) if account_lines else target_block}\n"
        "- 사기 의심 정황:\n"
        f"  {summary or '(입금·송금 요구 내용을 적어 주세요)'}\n"
        f"{detail_block}\n"
        "- 요청 사항: 의심 계좌 지급정지 및 피해 확산 방지 (피해 발생 시 즉시 1332로 전화)\n"
        "\n" + footnote
    )

    return [
        {
            "id": "police",
            "agency": links[0]["name"],
            "short": links[0].get("short") or "경찰청",
            "url": links[0]["url"],
            "title": "경찰청 사이버범죄 신고 내용",
            "body": police_body.strip(),
        },
        {
            "id": "kisa",
            "agency": links[1]["name"],
            "short": links[1].get("short") or "KISA",
            "url": links[1]["url"],
            "title": "KISA 스미싱·스팸 신고 내용",
            "body": kisa_body.strip(),
        },
        {
            "id": "fss",
            "agency": links[2]["name"],
            "short": links[2].get("short") or "금감원",
            "url": links[2]["url"],
            "title": "금감원 보이스피싱 신고 내용",
            "body": fss_body.strip(),
        },
    ]


def _drafts_en(table, mode_label, checked_at, target_block, account_lines,
               community_line, level_label, score, summary, detail_block, action_block) -> list:
    footnote = table["footnote"]
    links = table["links"]
    ftc_body = (
        "[Fraud report]\n"
        f"- Report type: {mode_label}\n"
        f"- Checked at: {checked_at} (KST, SafeCheck AI check)\n"
        f"- Suspected target(s):\n{target_block}\n"
        "- Money lost: nothing yet — no payment, transfer or app install (add the amount and time if you did pay)\n"
        f"{community_line}\n"
        "[SafeCheck AI result]\n"
        f"- Risk level: {level_label} · {score}/100\n"
        f"- Summary: {summary}\n"
        "- Key findings:\n"
        f"{detail_block}\n"
        f"{action_block}\n"
        "[Attachments]\n"
        "- Screenshots of the message, chat or document\n"
        "\n" + footnote
    )

    ic3_body = (
        "[Internet crime complaint]\n"
        f"- Crime type: {mode_label}\n"
        f"- Checked at: {checked_at} (KST, SafeCheck AI check)\n"
        f"- Suspected target(s):\n{target_block}\n"
        "- Financial loss: none yet (add amount and date if money was sent)\n"
        f"{community_line}\n"
        "[SafeCheck AI result]\n"
        f"- Risk level: {level_label} · {score}/100\n"
        f"- Summary: {summary}\n"
        "- Key findings:\n"
        f"{detail_block}\n"
        f"{action_block}\n"
        "[Attachments]\n"
        "- Original message headers, screenshots, and the link or phone number used\n"
        "\n" + footnote
    )

    identity_body = (
        "[Identity theft / impersonated notice report]\n"
        f"- Report type: {mode_label}\n"
        f"- Checked at: {checked_at} (KST, SafeCheck AI check)\n"
        f"- Suspected target(s):\n{chr(10).join(account_lines) if account_lines else target_block}\n"
        "- What happened:\n"
        f"  {summary}\n"
        "- Why it is suspicious:\n"
        f"{detail_block}\n"
        f"{community_line}"
        "- Request: if you entered personal details, an SSN, or card or bank information, "
        "include it here so a recovery plan and fraud alerts can be set up.\n"
        "\n" + footnote
    )

    return [
        {
            "id": "ftc",
            "agency": links[0]["name"],
            "short": links[0].get("short") or "FTC",
            "url": links[0]["url"],
            "title": "FTC fraud report — reportfraud.ftc.gov",
            "body": ftc_body.strip(),
        },
        {
            "id": "ic3",
            "agency": links[1]["name"],
            "short": links[1].get("short") or "IC3",
            "url": links[1]["url"],
            "title": "FBI IC3 internet crime complaint",
            "body": ic3_body.strip(),
        },
        {
            "id": "idtheft",
            "agency": links[2]["name"],
            "short": links[2].get("short") or "IdentityTheft.gov",
            "url": links[2]["url"],
            "title": "IdentityTheft.gov report and recovery plan",
            "body": identity_body.strip(),
        },
    ]


def _drafts_ja(table, mode_label, checked_at, target_block, account_lines,
               community_line, level_label, score, summary, detail_block, action_block) -> list:
    footnote = table["footnote"]
    links = table["links"]
    npa_body = (
        "[相談・通報の内容]\n"
        f"- 通報の種類：{mode_label}\n"
        f"- 確認日時：{checked_at}（韓国時間／セーフチェックAI判定）\n"
        f"- 不審な対象：\n{target_block}\n"
        "- 被害の状況：まだ送金・決済・アプリのインストールはしていません（被害がある場合は金額と日時を記入してください）\n"
        f"{community_line}\n"
        "[セーフチェックAI判定結果]\n"
        f"- 危険度：{level_label} {score}点／100\n"
        f"- 要約：{summary}\n"
        "- 主な根拠：\n"
        f"{detail_block}\n"
        f"{action_block}\n"
        "[添付]\n"
        "- 問題のメッセージ・やり取り・書類のスクリーンショット\n"
        "- 急ぎの場合：警察相談専用電話 #9110（24時間）\n"
        "\n" + footnote
    )

    caa_body = (
        "[消費生活相談の内容]\n"
        f"- 相談の種類：{mode_label}\n"
        f"- 確認日時：{checked_at}\n"
        f"- 不審な対象：\n{target_block}\n"
        "- 相談の要点：\n"
        f"  {summary}\n"
        "- 危険と判断した理由：\n"
        f"{detail_block}\n"
        "- 相談先：消費者ホットライン 188（最寄りの消費生活センターにつながります）\n"
        "\n" + footnote
    )

    kokusen_body = (
        "[消費生活トラブルの相談内容]\n"
        f"- 相談の種類：{mode_label}\n"
        f"- 確認日時：{checked_at}\n"
        "- 不審な対象：\n"
        f"{chr(10).join(account_lines) if account_lines else target_block}\n"
        "- トラブルの状況：\n"
        f"  {summary}\n"
        "- 問題点：\n"
        f"{detail_block}\n"
        "- 希望する対応：悪質な事業者・サイトに関する情報提供と、被害拡大を防ぐための注意喚起\n"
        "\n" + footnote
    )

    return [
        {
            "id": "npa",
            "agency": links[0]["name"],
            "short": links[0].get("short") or "警察庁",
            "url": links[0]["url"],
            "title": "警察庁 サイバー犯罪の相談・通報 下書き",
            "body": npa_body.strip(),
        },
        {
            "id": "caa",
            "agency": links[1]["name"],
            "short": links[1].get("short") or "消費者庁",
            "url": links[1]["url"],
            "title": "消費者庁（188）相談内容の下書き",
            "body": caa_body.strip(),
        },
        {
            "id": "kokusen",
            "agency": links[2]["name"],
            "short": links[2].get("short") or "国民生活センター",
            "url": links[2]["url"],
            "title": "国民生活センター 相談内容の下書き",
            "body": kokusen_body.strip(),
        },
    ]
