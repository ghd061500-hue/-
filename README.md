# 세이프체크 (SafeCheck) — 유료 판독 웹 서비스

문자 캡처 · 중고거래 대화 · 등기부등본 · 공문서 · 계약서 사진과 **PDF 파일**을 AI가 읽고
스미싱 / 중고거래·부업 사기 / 전월세 위험 / 공문서 사칭 / 독소조항 위험을 판정하는 웹 서비스.
무료 맛보기 1회 후 유료 이용권으로 정밀 리포트를 여는 **수익화 구조**가 서버에 구현되어 있다.
결제는 **페이앱(PayApp) REST API v2**로 연동되어 있다.

## 수익화 구조

| 구분 | 가격 | 내용 |
| --- | --- | --- |
| 무료 맛보기 (1회) | 0원 | 위험도 · 점수 + 2줄 요약만 공개. 세부 근거/조치안은 잠금 |
| 1회 정밀 판독 리포트 (`single`) | **첫 구매 1,000원** / 이후 **1,900원** | 사진·PDF 1건 전체 분석(항목별 근거 · 수정 권고안 · 링크/도메인 판독 · 다음 단계). 구매일로부터 30일 내 사용 |
| 가족 안심 패스 (`pass30`) | 6,900원 | 30일간 5가지 판독 무제한 |

- 첫 정밀 리포트 특가(1,000원, 페이앱 최소 결제 금액)는 **유료 결제 이력이 없는 이용자**에게 한 번만 적용된다.
  판정은 서버에서만 한다: ① 서명 쿠키 `sc_used_welcome`(HMAC) ② 주문 DB에서 같은 휴대폰 번호로 `paid`/`used` 주문이 있는지.
  쿠키를 지우고 다시 시도해도 같은 번호의 결제 기록이 남아 있으면 1,900원이 청구된다.
- 금액은 클라이언트가 보내는 값이 아니라 서버가 정한다. `/api/config`가 `firstPurchaseEligible`, `singlePrice`(1000|1900)를 내려 주고,
  `/api/payapp/request`가 그 상태로 1,000/1,900/6,900원 중 하나를 골라 주문에 기록한다.
  `/api/payapp/feedback`은 웹노티 금액이 주문 금액과 같고 그 금액이 **현재 요금표 안에 있을 때만** 승인한다(3,900원 같은 옛 금액은 거절).

## 판독 모드 (5종)

| 키 | 탭 이름 | 대상 | 프롬프트가 집중해서 보는 것 |
| --- | --- | --- | --- |
| `smishing` | 스미싱 | 문자·카톡·악성 링크 | 발신자 사칭, 링크 도메인 변조·단축 URL, 송금·앱 설치 유도 |
| `trade` | 중고·부업 | 당근·번개장터·중고나라, 인스타 DM·텔레그램 | 가짜 안전결제 링크, 선입금·예약금, 위조 송금증·사업자등록증, 팀미션·리뷰 알바·먹튀 쇼핑몰 |
| `realestate` | 부동산·전월세 | 등기부등본·건축물대장·임대차 계약서 | 근저당·가압류·신탁등기, 임대인 불일치, 채권최고액 비율, 특약 독소조항, 전입신고·확정일자·보증금 반환보증 |
| `contract` | 계약서 | 근로·프리랜서·용역·합의서 | 일방 해지권, 과도한 위약금, 책임 전가, 자동 갱신, 관할법원·경업금지 |
| `official` | 공문서·고지서 | 법원·검찰·경찰 출석요구서, 과태료·세금·건강보험 고지 | 직인·문서번호 형식, `.go.kr` 사칭 도메인·QR, 계좌 입금 요구, 즉시 압박 표현 |

`mode`를 비우거나 모르는 값을 보내면 `smishing`으로 처리한다. 예전 화면·링크가 보내는 `quote`(견적서)는
`trade`의 별칭(`MODE_ALIASES`)으로 남겨 두어 같은 판독을 받는다.

- 무료 맛보기 기록은 HMAC 서명 쿠키(`sc_trial`)로 관리되어 값 위조가 불가능하다.
- 이용권은 HMAC 서명 토큰(`PASS_SIGNING_SECRET` 기반)으로 발급되어 `sc_pass` HttpOnly 쿠키와 JSON `token` 두 곳으로 전달된다.
  토큰이 자체 서명 방식이라 **Render가 재시작·재배포되어도 30일 패스는 그대로 유효**하다.
- 1회권은 크레딧(1개)으로 관리되고, 사용 시 크레딧이 차감된 새 토큰이 재발급된다.
  토큰에는 주문번호(`oid`)가 들어 있어, 사용한 1회권 주문으로는 크레딧을 다시 받을 수 없다.
- 결제 직후에는 대기 중인 스캔(`scanId`)을 즉시 열어 주므로, 사진을 다시 올리지 않아도 정밀 리포트가 바로 뜬다.

## 다국어 (KR / EN / JA)

- 상단 헤더의 `한국어 · EN · 日本語` 토글로 전환한다. 우선순위는 **URL `?lang=` → 사용자가 고른 언어(localStorage `sc_lang`) → 브라우저 `navigator.language`/`Accept-Language` → 한국어**이고,
  사용자가 한 번 고르면 그 선택이 고정된다(`?lang=en` 링크를 공유하면 받는 사람도 그 언어로 열린다).
- 화면 문구는 `public/index.html`의 `I18N` 사전(ko/en/ja 각 208개 키) 하나로 관리한다. 정적 마크업은 `data-i18n`/`data-i18n-html`/`data-i18n-ph`/`data-i18n-aria`, 스크립트는 `t('key')`를 쓴다.
- `/api/analyze`에 `lang`을 함께 보내면 서버가 **해당 언어 프롬프트**(`PROMPTS_EN`·`PROMPTS_JA`, 스키마 힌트 포함)로 판독하고 리포트·신고 도우미·오류 문구를 그 언어로 돌려준다.
  - `en`: USPS/FedEx/IRS/은행 사칭, Facebook Marketplace·Zelle/Venmo/CashApp·원격 근무 사기, 렌트/리스 사기, 계약·NDA, 세금·공공 고지서
  - `ja`: ヤマト運輸・佐川急便・国税庁・銀行なりすまし, メルカリ・LINE誘導・闇バイト, 賃貸の初期費用・敷金礼金・特約, 業務委託契約, 裁判所・税務署の督促
  - 오탐 방지 원칙(구체적 증거 없으면 단정 금지, 정상 문서는 `safe`)은 세 언어 동일하다.
- 신고 도우미 기관도 언어권에 맞춰 바뀐다: ko 경찰청·KISA·금감원 / en FTC(reportfraud.ftc.gov)·IC3(ic3.gov)·IdentityTheft.gov / ja 警察庁(#9110)·消費者庁(188)·国民生活センター.
- 결제: `ko`는 기존 **페이앱(원화)** 그대로, `en`/`ja`는 USD(첫 검사 US$0.99, 정가 US$1.99, 30일 패스 US$4.99)·JPY(¥150 / ¥300 / 30日パス ¥790)로 표시하고
  `GLOBAL_CHECKOUT_SINGLE_URL`·`GLOBAL_CHECKOUT_PASS_URL`이 있으면 그 체크아웃으로 보낸다. 없으면 결제 버튼이 비활성화되고
  "Global card & Apple Pay checkout is opening soon — free preview is available now" 안내가 뜬다.

## 페이앱 결제 흐름

1. 프론트에서 이용권 선택 + 휴대폰 번호 입력 → `POST /api/payapp/request`
2. 서버가 주문번호(`order_id`)를 만들고 주문 DB에 `pending`으로 저장한 뒤
   `cmd=payrequest`로 결제창 URL(`payurl`)을 받아 돌려준다. 브라우저는 그 URL로 이동한다.
3. 결제가 끝나면 페이앱이 `feedbackurl`(`POST /api/payapp/feedback`)로 승인 결과를 보낸다.
   서버는 `userid`·`linkkey`·`linkval`, `hash`(sha256(userid+responsedate+requestkey)), 결제금액을 검증하고
   `pay_state=4`면 주문을 `paid`로 바꾼다. 응답은 항상 HTTP 200 + 평문 `SUCCESS`/`FAIL`.
4. 사용자는 `returnurl`(`/?payapp_order=<order_id>`)로 돌아오고, 프론트가 `GET /api/payapp/status`를
   최대 5회(1.5초 간격) 확인해 `paid`면 `sc_pass` 쿠키·토큰을 발급받아 잠금이 풀린다.

`skip_cstpage=y`라서 페이앱은 `returnurl`로 **POST**를 보낸다. 서버는 `POST /`를 받아 303으로
`GET /?payapp_order=...`로 돌려세워 새로고침 시 폼 재전송을 막는다.

## API

| 메서드 | 경로 | 설명 |
| --- | --- | --- |
| GET | `/api/config` | `payappConfigured`, `aiConfigured`, `trialAvailable`, `firstPurchaseEligible`, `singlePrice`, `pass`, 가격표(`pricing`) |
| GET | `/api/pass` | 현재 이용권 상태(플랜 · 남은 크레딧 · 만료일) |
| POST | `/api/analyze` | 판독. `{mode, text, image?, pdf?, passToken?, scanId?}` — `mode`는 위 5종 중 하나, `image`는 base64/data URL 사진, `pdf`는 base64/data URL PDF(또는 multipart `pdf` 파일). 무료면 `access: "preview"`(요약만), 이용권 있으면 `access: "full"`. 무료 소진 시 HTTP 402 |
| POST | `/api/payapp/request` | `{plan: "single"\|"pass30", phone: "010..."}` → `{ok, orderId, payUrl, amount, originalAmount, welcomePrice}` (금액은 서버가 결정) |
| POST | `/api/payapp/feedback` | 페이앱 웹노티. 서명·금액 검증 후 주문 상태 반영, 항상 `SUCCESS`/`FAIL` 평문 응답 |
| GET | `/api/payapp/status?order_id=...` | 주문 상태 확인. `paid`면 `sc_pass` 쿠키 + `token` 발급(첫 결제면 `sc_used_welcome`도 함께 발급), 미결제면 `{ok, paid:false}` |
| POST | `/api/report-scam` | 사기 제보 DB. `{mode, targets:[{type:"phone"\|"domain"\|"url"\|"account", value}]}` (최대 5개) → `{ok, saved, duplicates, targets, suspects, community_reports, message}`. 같은 세션/IP의 24시간 내 중복은 세지 않고, 시간당 20건을 넘으면 429 |
| GET | `/api/global/checkout?plan=single\|pass30&lang=en\|ja` | 해외 결제 체크아웃 주소. `GLOBAL_CHECKOUT_*_URL`이 설정돼 있으면 `{ok:true, url}`, 없으면 `{ok:false, code:"coming_soon", message}`(무료 맛보기 안내). `lang=ko`는 400 `ko_uses_payapp` |
| GET | `/terms` · `/privacy` · `/refund` | 이용약관·개인정보처리방침·환불규정 페이지. `?lang=ko\|en\|ja`(없으면 `Accept-Language`). 해외 결제 심사용 영문·일문 정책과 사업자 정보를 함께 표시 |
| GET | `/api/health` | 헬스 체크 |

## 신고 도우미 · 사기 제보 DB

### 1. 공식 기관 신고 도우미
- 판독 결과(카테고리 · 위험도 점수 · 요약 · 핵심 근거 · 추출된 의심 번호·링크·계좌)를 조합해
  **경찰청(ecrm.police.go.kr) · KISA 불법스팸대응센터(spam.kisa.or.kr) · 금감원 보이스피싱 지킴이(www.fss.or.kr)**
  양식에 바로 붙여넣을 신고용 요약문 3종을 서버가 만든다(`scam_reports.build_report_guide`).
- 응답의 `report_guide.drafts[]`에 기관별 제목·본문·글자수가, `report_guide.links[]`에 공식 링크가 들어간다.
  화면은 결과 영역 하단의 ‘공식 기관 신고 도우미’ 카드에서 기관 탭 → 본문 미리보기 → **원클릭 복사** → 바로가기 버튼으로 쓴다.
- 본문에는 “외부 기관 사이트에서 본인인증 후 복사한 내용을 붙여넣어 접수하세요”와 허위 신고 주의 문구가 함께 들어간다.
- 무료 맛보기(preview)에서는 잠금 해제되는 세부 근거를 신고서에 넣지 않고 요약·의심 대상만 담는다(정밀 리포트는 근거·조치안까지 포함).

### 2. 자체 사기 제보 누적 DB
- 테이블 `scam_reports`(대상별 누적 건수)와 `scam_report_events`(제보 1건 = 1행, 중복 방지·집계용).
  SQLite와 PostgreSQL에서 같은 테이블 정의를 쓴다(`scam_reports.id`는 SQLite=INTEGER AUTOINCREMENT, PG=IDENTITY).
  - `scam_reports`: `target_key`(정규화 키), `target_type`, `target_value`, `host`, `mode`, `report_count`,
    `reporter_count`, `first_reported_at`, `last_reported_at` — `UNIQUE(target_key, mode)`.
- 정규화: 전화번호는 숫자만(`010-1234-5678` = `01012345678`, `+82 10 …` 동일), 도메인은 소문자 호스트에서 `www.` 제거,
  URL은 호스트+경로(소문자·쿼리 제거), 계좌번호는 숫자 10~16자리면서 전화번호가 아닌 것.
- **저장 범위**: 추출된 의심 값만 남기고 문자·서류·대화 원문은 저장하지 않는다. 계좌번호는 원문 대신 SHA-256 앞 24자 키와
  마스킹 표기(`110-****-6789`)만 보관한다.
- 어뷰징 방지: 같은 세션(쿠키 `sc_rid`)+IP는 같은 대상을 **24시간** 동안 다시 제보해도 새로 세지 않고,
  같은 IP는 **1시간** 안에 같은 대상을 다시 제보할 수 없다. IP당 시간당 20건을 넘으면 429.
- 판독 시 `/api/analyze`가 입력 텍스트·PDF 텍스트·AI 결과에서 의심 번호·도메인·계좌를 추출해 DB와 대조하고,
  일치하면 `community_reports`를 내려준다. 화면은 결과 상단에
  **“⚠️ 세이프체크 이용자 N명이 사기·스미싱으로 제보한 번호/링크입니다”** 경고 배지를 보여 준다.
- 결과 화면의 **‘제보하기’** 버튼이 추출된 대상만 `POST /api/report-scam`으로 보낸다.
- 영속성: `DATABASE_URL`(Neon PostgreSQL)이 설정돼 있으면 주문·제보가 영구 저장되고, 없으면 `/tmp` 파일이라
  Render 재시작·재배포 시 사라진다. DB가 없을 때만 Render Disk(`/var/data`)·`SAFECHECK_DB`가 쓰인다.

## 저장소 (SQLite / PostgreSQL 듀얼 백엔드)

- `db.py`가 두 백엔드를 같이 쓴다. `DATABASE_URL`이 있으면 PostgreSQL(Neon), 없으면 SQLite 파일이다.
- 앱 코드는 sqlite3 스타일(`?` 플레이스홀더, `conn.execute(sql, params)`, `row["col"]`) 그대로 두고,
  `db.py`가 PG로 넘길 때 `?`→`%s`, `INTEGER PRIMARY KEY AUTOINCREMENT`→`IDENTITY`, `PRAGMA`→`information_schema`를 바꿔 준다.
- 연결은 요청마다 짧게 열고 닫는다(Neon 유휴 연결 차단 대응). 첫 문장에서 연결이 끊겼으면 한 번만 다시 붙고,
  이미 성공한 문장이 있는 트랜잭션이면 재시도하지 않고 오류를 그대로 올린다(중복 쓰기 방지).
- PG에서 `ON CONFLICT … DO UPDATE`의 값 참조는 테이블 이름을 붙여야 모호성 오류(42702)가 나지 않는다 —
  SQLite는 접두사를 해석하지 못하므로 문장을 백엔드별로 만든다(`scam_reports._upsert_report_sql`).
- `/api/health`의 `db` 값(`sqlite`|`postgres`)으로 지금 어느 백엔드로 돌고 있는지 바로 확인할 수 있다.

## PDF 판독

- 업로드: 프론트가 PDF를 base64 data URL로 `pdf` 필드에 담아 기존 JSON 방식 그대로 보낸다(파일 첨부 테스트용 multipart `pdf`도 받는다).
- 처리(`extract_pdf`): PyMuPDF로 전체 페이지 텍스트를 추출하고, 앞 3페이지는 144dpi JPEG로 렌더링해 Vision 모델에 함께 넘긴다.
  그래서 글자 PDF와 스캔 PDF(글자 없이 그림만 있는 경우) 모두 같은 경로로 판독된다. 표·금액·조항 배치는 이미지가, 나머지 페이지는 추출 텍스트가 근거가 된다.
- 제한: PDF 15MB, 10페이지, 추출 텍스트 12,000자, 렌더링 3페이지. 요청 본문 한도는 26MB(`MAX_CONTENT_LENGTH`).
- 오류는 한국어 안내로 돌려준다: `pdf_too_large`(413), `pdf_too_many_pages`, `pdf_locked`(암호 걸린 PDF), `pdf_invalid`(손상·PDF 아님),
  `pdf_empty`(빈 파일·읽을 내용 없음), `pdf_unreadable`, `pdf_unavailable`(PyMuPDF 미설치). 판독 실패 시 무료 맛보기 쿠키는 소모되지 않는다.
- 설정은 `/api/config`의 `pdf: {supported, maxMb, maxPages, renderPages}`로도 확인할 수 있다.

## 환경변수

| 변수 | 필수 | 설명 |
| --- | --- | --- |
| `OPENAI_API_KEY` | ✅ | 사진·PDF·문자 판독(gpt-4o-mini Vision) |
| `PAYAPP_USERID` | 결제 시 | 페이앱 가맹점 아이디 (기본값 `nakedjean`) |
| `PAYAPP_LINKKEY` | 결제 시 | 페이앱 연동 KEY (웹노티 검증) |
| `PAYAPP_LINKVAL` | 결제 시 | 페이앱 연동 VALUE (웹노티 검증) |
| `PAYAPP_REQUESTKEY` | 결제 시 | 페이앱 결제 KEY (요청·웹노티 해시) |
| `PASS_SIGNING_SECRET` | 권장 | 이용권 서명 키. 없으면 `TOSS_SECRET_KEY` → `APP_SECRET` → `SESSION_SECRET` → 내장 기본값 순으로 대체 |
| `PUBLIC_BASE_URL` | 선택 | `feedbackurl`·`returnurl`에 쓸 외부 주소(기본: 요청 호스트) |
| `SAFECHECK_DB` | 선택 | SQLite로 돌릴 때 주문·제보 DB 경로(기본: `/var/data`가 있으면 그곳, 아니면 `/tmp/safecheck_payapp.db`) |
| `DATABASE_URL` | 선택 | 있으면 이 PostgreSQL(Neon)에 저장한다. 없으면 SQLite 파일로 동작(로컬·테스트) |
| `SAFECHECK_DATA_DIR` | 선택 | 영속 디스크 마운트 경로를 직접 지정할 때(예: Render Disk) |
| `COOKIE_SECURE` | 선택 | `1`이면 쿠키 Secure 강제(로컬 http 테스트용으로 끔) |
| `GLOBAL_CHECKOUT_SINGLE_URL` | 선택 | 해외 결제(Lemon Squeezy 등) 1회 리포트 체크아웃 URL. 비어 있으면 en/ja 화면에 "Global card & Apple Pay checkout is opening soon" 안내만 뜬다 |
| `GLOBAL_CHECKOUT_PASS_URL` | 선택 | 해외 결제 30일 패스 체크아웃 URL |

네 키 중 하나라도 비어 있으면 `/api/config`가 `payappConfigured: false`를 돌려주고,
화면에는 "결제 연동 준비 중" 안내가 뜬다(결제창은 열리지 않음).

## 배포 (Render)

- Build: `pip install -r requirements.txt`
- Start: `gunicorn app:app` (Procfile 포함)
- 배포 후 점검: `/api/health`, `/api/config` → `aiConfigured`/`payappConfigured` 값 확인,
  `/api/payapp/request`로 결제창 URL이 실제로 발급되는지 확인

## 테스트

```bash
python3 -m pytest -q
# 또는
python3 -m unittest discover -s tests -v
```

OpenAI·페이앱 호출은 모두 가짜 응답으로 대체해 결제 요청 파라미터, 웹노티 해시·금액 위변조 거절,
상태 조회 쿠키 발급, 1회권 중복 발급 차단, 무료 맛보기 제한, 위조 토큰 거절 등을 검증한다.
`tests/test_reports.py`는 번호·도메인·계좌 정규화, 의심 값 추출(공식 도메인 제외), 제보 저장·중복 방지·IP 제한·
원문 미저장(계좌 해시), 판독 응답의 `community_reports` 배지와 기관별 신고서 초안까지 검증한다.
PDF는 테스트 안에서 실제 최소 PDF를 만들어(글자 PDF · 스캔 이미지 PDF · 암호 걸린 PDF) 텍스트 추출·페이지 렌더링·
오류 안내(용량/페이지/암호/손상)·multipart 업로드까지 확인한다.
`tests/test_i18n.py`는 언어 코드 정규화, en/ja 프롬프트·리포트·신고 기관(FTC/IC3, 警察庁/消費者庁), 언어별 오류 문구,
해외 체크아웃 URL 유무에 따른 `coming_soon` 동작, 정책 페이지의 영문·일문 사업자 정보와 환불 조항, 화면의 언어 토글까지 검증한다.
현재 전체 152건이 통과한다.

## 사업자 정보

상호명 네이키드진컴퍼니 · 사업자등록번호 155-23-01782 · 대표자 홍여진
서울특별시 광진구 아차산로40길 40, 2층 202호 (자양동) · 고객센터 이메일 문의 (h_yz1314@naver.com)
호스팅 제공: Render
통신판매업신고: 제 2025-서울광진-1204 호
