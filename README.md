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

## 페이앱 결제 흐름

1. 프론트에서 이용권 선택 + 휴대폰 번호 입력 → `POST /api/payapp/request`
2. 서버가 주문번호(`order_id`)를 만들고 SQLite(`/tmp/safecheck_payapp.db`)에 `pending`으로 저장한 뒤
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
| GET | `/api/health` | 헬스 체크 |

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
| `SAFECHECK_DB` | 선택 | 주문 DB 경로(기본 `/tmp/safecheck_payapp.db`) |
| `COOKIE_SECURE` | 선택 | `1`이면 쿠키 Secure 강제(로컬 http 테스트용으로 끔) |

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
PDF는 테스트 안에서 실제 최소 PDF를 만들어(글자 PDF · 스캔 이미지 PDF · 암호 걸린 PDF) 텍스트 추출·페이지 렌더링·
오류 안내(용량/페이지/암호/손상)·multipart 업로드까지 확인한다.

## 사업자 정보

상호명 네이키드진컴퍼니 · 사업자등록번호 155-23-01782 · 대표자 홍여진
서울특별시 광진구 아차산로40길 40, 2층 202호 (자양동) · 고객센터 이메일 문의 (h_yz1314@naver.com)
호스팅 제공: Render
통신판매업신고: 제 2025-서울광진-1204 호
