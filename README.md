# 세이프체크 (SafeCheck) — 유료 판독 웹 서비스

문자 캡처 · 견적서 · 계약서 사진을 AI가 읽고 스미싱 / 바가지 / 독소조항 위험을 판정하는 웹 서비스.
무료 맛보기 1회 후 유료 이용권으로 정밀 리포트를 여는 **수익화 구조**가 서버에 구현되어 있다.
결제는 **페이앱(PayApp) REST API v2**로 연동되어 있다.

## 수익화 구조

| 구분 | 가격 | 내용 |
| --- | --- | --- |
| 무료 맛보기 (1회) | 0원 | 위험도 · 점수 + 2줄 요약만 공개. 세부 근거/조치안은 잠금 |
| 1회 정밀 판독 리포트 (`single`) | 3,900원 | 사진 1건 전체 분석(항목별 근거 · 수정 권고안 · 링크/QR 판독 · 다음 단계). 구매일로부터 30일 내 사용 |
| 가족 안심 패스 (`pass30`) | 4,900원 | 30일간 무제한 판독 |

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
| GET | `/api/config` | `payappConfigured`, `aiConfigured`, `trialAvailable`, `pass`, 가격표 |
| GET | `/api/pass` | 현재 이용권 상태(플랜 · 남은 크레딧 · 만료일) |
| POST | `/api/analyze` | 판독. 무료면 `access: "preview"`(요약만), 이용권 있으면 `access: "full"`. 무료 소진 시 HTTP 402 |
| POST | `/api/payapp/request` | `{plan: "single"\|"pass30", phone: "010..."}` → `{ok, orderId, payUrl, amount}` |
| POST | `/api/payapp/feedback` | 페이앱 웹노티. 서명·금액 검증 후 주문 상태 반영, 항상 `SUCCESS`/`FAIL` 평문 응답 |
| GET | `/api/payapp/status?order_id=...` | 주문 상태 확인. `paid`면 `sc_pass` 쿠키 + `token` 발급, 미결제면 `{ok, paid:false}` |
| GET | `/api/health` | 헬스 체크 |

## 환경변수

| 변수 | 필수 | 설명 |
| --- | --- | --- |
| `OPENAI_API_KEY` | ✅ | 사진·문자 판독(gpt-4o-mini Vision) |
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

## 사업자 정보

상호명 네이키드진 · 사업자등록번호 155-23-01782 · 대표자 홍여진
서울 광진구 아차산로40길 40 202호 · 고객센터 010-2063-1314 · h_yz1314@naver.com
통신판매업신고: 재발급 신청 중
