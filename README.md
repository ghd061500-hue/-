# 세이프체크 (SafeCheck) — 유료 판독 웹 서비스

문자 캡처 · 견적서 · 계약서 사진을 AI가 읽고 스미싱 / 바가지 / 독소조항 위험을 판정하는 웹 서비스.
무료 맛보기 1회 후 유료 이용권으로 정밀 리포트를 여는 **수익화 구조**가 서버에 구현되어 있다.

## 수익화 구조

| 구분 | 가격 | 내용 |
| --- | --- | --- |
| 무료 맛보기 (1회) | 0원 | 위험도 · 점수 + 2줄 요약만 공개. 세부 근거/조치안은 잠금 |
| 1회 정밀 판독 리포트 | 3,900원 | 사진 1건 전체 분석(항목별 근거 · 수정 권고안 · 링크/QR 판독 · 다음 단계). 구매일로부터 30일 내 사용 |
| 가족 안심 패스 | 4,900원 | 30일간 무제한 판독 |

- 무료 맛보기 기록은 HMAC 서명 쿠키(`sc_trial`)로 관리되어 값 위조가 불가능하다.
- 이용권은 HMAC 서명 토큰(`PASS_SIGNING_SECRET` 기반)으로 발급되어 `sc_pass` HttpOnly 쿠키와 JSON `token` 두 곳으로 전달된다.
  토큰이 자체 서명 방식이라 **Render가 재시작·재배포되어도 30일 패스는 그대로 유효**하다.
- 1회권은 크레딧(1개)으로 관리되고, 사용 시 크레딧이 차감된 새 토큰이 재발급된다.
- 결제 직후에는 대기 중인 스캔(`scanId`)을 즉시 열어 주므로, 사진을 다시 올리지 않아도 정밀 리포트가 바로 뜬다.

## API

| 메서드 | 경로 | 설명 |
| --- | --- | --- |
| GET | `/api/config` | `tossClientKey`, `tossConfigured`, `aiConfigured`, `trialAvailable`, `pass`, 가격표 |
| GET | `/api/pass` | 현재 이용권 상태(플랜 · 남은 크레딧 · 만료일) |
| POST | `/api/analyze` | 판독. 무료면 `access: "preview"`(요약만), 이용권 있으면 `access: "full"`. 무료 소진 시 HTTP 402 |
| POST | `/api/payments/confirm` | 토스 결제 승인 → 서명된 이용권 발급. 금액 위변조(3,900/4,900 외)는 400으로 거절 |
| GET | `/payment/success` · `/payment/fail` | 토스 결제창 리다이렉트 복귀 URL (앱을 다시 띄우고 쿼리 파라미터로 승인 처리) |
| GET | `/api/health` | 헬스 체크 |

## 환경변수

| 변수 | 필수 | 설명 |
| --- | --- | --- |
| `OPENAI_API_KEY` | ✅ | 사진·문자 판독(gpt-4o-mini Vision) |
| `TOSS_CLIENT_KEY` | 결제 시 | 토스페이먼츠 클라이언트 키 (프론트 결제창) |
| `TOSS_SECRET_KEY` | 결제 시 | 토스페이먼츠 시크릿 키 (서버 승인) |
| `PASS_SIGNING_SECRET` | 권장 | 이용권 서명 키. 없으면 `TOSS_SECRET_KEY` → `APP_SECRET` → 내장 기본값 순으로 대체 |
| `APP_SECRET` | 선택 | 위 대체 키 |
| `COOKIE_SECURE` | 선택 | `1`이면 쿠키 Secure 강제(로컬 http 테스트용으로 끔) |

`TOSS_CLIENT_KEY`·`TOSS_SECRET_KEY`가 없으면 `/api/config`가 `tossConfigured: false`를 돌려주고,
화면에는 "PG 심사/키 등록 전" 안내가 뜬다(결제창은 열리지 않음). 키를 넣는 순간 코드 수정 없이 실제 결제가 켜진다.

## 배포 (Render)

- Build: `pip install -r requirements.txt`
- Start: `gunicorn app:app` (Procfile 포함)
- 배포 후 점검: `/api/health`, `/api/config` → `aiConfigured`/`tossConfigured` 값 확인

## 테스트

```bash
python3 -m unittest discover -s tests -v
```

OpenAI·토스페이먼츠 호출은 모두 가짜 응답으로 대체해 무료 맛보기 제한, 1회권 크레딧 차감,
30일 패스 무제한, 금액 위변조 거절, 중복 승인(멱등), 위조 토큰 거절 등을 검증한다.

## 사업자 정보

상호명 네이키드진 · 사업자등록번호 155-23-01782 · 대표자 홍여진
서울 광진구 아차산로40길 40 202호 · 고객센터 010-2063-1314 · h_yz1314@naver.com
통신판매업신고: 재발급 신청 중
