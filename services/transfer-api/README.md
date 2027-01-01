# transfer-api

이체 요청 접수, 결재(maker-checker), 복식부기 원장을 맡는 서비스. Spring Boot 4.1.3, Java 21.
스키마는 `src/main/resources/db/migration`의 Flyway 파일로만 바꾼다(ERD: `docs/erd/erd.md`).

## 로컬 실행 (PowerShell)

```powershell
cd services\transfer-api

# 1) 로컬 전용 비밀번호를 정한다(가짜 값, 이 터미널에서만 유효). 두 번째 터미널에서도 같은 값으로 다시 실행해야 한다.
$env:POSTGRES_PASSWORD = "dev-local-only"

# 2) 개발용 DB 켜기
docker compose -f dev\compose.yml up -d

# 3) 앱 실행. 시작할 때 Flyway가 테이블을 만든다.
.\gradlew.bat bootRun
```

- 확인: 브라우저에서 http://localhost:8081/actuator/health → `{"status":"UP"}`
- DB 끄기: `docker compose -f dev\compose.yml down` (데이터까지 지우려면 `down -v`)
- DB를 처음부터 다시 만들려면 `down -v` 후 다시 `up -d`

## 테스트

`.\gradlew.bat test`. DB가 필요한 테스트는 `POSTGRES_PASSWORD` 환경변수가 있을 때만 실행된다(위 1, 2번을 먼저).

## 게이트웨이 요청 확인 (HMAC, ADR-0004)

게이트웨이가 넘기는 요청(`POST /v1/transfers` 등)은 HMAC 서명이 맞아야 처리한다. 다른 내부 서비스가 기업 이름을 꾸며 이체를 넣는 것을 막는다(위협 T15).

- 키는 환경변수 `PQC_GATEWAY_HMAC_KEYS`로만 넣는다. 형식은 `키ID:base64`이고, 키를 바꾸는 동안에는 쉼표로 두 개를 둔다(`gw-old:...,gw-new:...`). 키는 32바이트 이상이어야 하고, 형식이 틀리면 앱이 시작하지 않는다.
- **키 ID는 게이트웨이 규칙(영문 소문자, 숫자, `-`로 1~32자)에 맞춰 만든다.** 이체 API는 더 넓게(`[A-Za-z0-9._-]{1,64}`) 받아서, 대문자나 `.` `_`가 든 키 ID는 이체 API는 시작해도 게이트웨이가 시작하지 않는다.
- **키가 없어도 앱은 시작한다.** 다만 결재 API와 `/actuator/health` 말고는 모두 401이다.
- 게이트웨이(팀원 B)에도 **같은 키**를 `GATEWAY_TRANSFER_API_HMAC_KID`, `GATEWAY_TRANSFER_API_HMAC_KEY`로 넣는다.
- 모든 경로에 적용하고, 예외는 원본 경로가 정확히 `/v1/transfers/{숫자}/approvals`(결재, W7부터 JWT)이거나 `/actuator/health`일 때뿐이다. 쿼리 문자열(`?...`)이 붙으면 어느 경로든 401이다.
- 실패하면 401 `{"result_code":"E1001","message":"요청을 확인할 수 없습니다"}`. 로그에는 실패 단계(`HEADERS`, `KEY_ID`, `TIMESTAMP`, `SIGNATURE`, `BODY_HASH`, `BODY_TOO_LARGE`, `QUERY_STRING`)와 키 ID만 남는다.
- 본문은 16KB까지 받는다.

로컬 키 만들기(PowerShell 5.1, 7 모두 됨. 앱을 실행할 창에서 `bootRun` 전에):

```powershell
# 32바이트 무작위 값을 base64로 만든다. 이 값은 이 창에서만 쓰고 저장소·채팅에 올리지 않는다(T9)
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:PQC_GATEWAY_HMAC_KEYS = "gw-local:" + [Convert]::ToBase64String($bytes)
```

시험 값(키, 본문, 서명)은 ADR-0004 "시험 값" 표에 있고, `GatewayRequestVerifierTest`가 그 값으로 확인한다.

## 이체 접수 API

`POST /v1/transfers` (명세: `docs/api/openapi.yaml`의 `createTransfer`, 규칙: ADR-0005). 게이트웨이만 부른다(위 HMAC 필요).

- 본문은 `transfer` 객체뿐이다(`security`는 게이트웨이가 뗀다). 항목 제약은 게이트웨이와 같고 여기서 한 번 더 확인한다.
- 새로 접수하면 201 `0000`. 승인 수가 0이면 원장에 바로 기록하고 `POSTED`, 1 이상이면 `PENDING_APPROVAL`이다.
- 같은 키·같은 내용은 200 `E2001`과 기존 이체, 같은 키·다른 내용은 409 `E2011`.
- 출금 계좌가 없거나, 다른 기업 것이거나, 동결이면 모두 422 `E2005`. 기업의 `SYSTEM` 계정을 비활성화해도 새 접수가 `E2005`로 막힌다(로그에는 이유가 남는다).
- 정책 구간이 없는 금액은 승인 1명이 필요하다. 소액을 자동 승인하려면 `amount_from = 0`, `required_approvals = 0` 구간을 넣는다.
- 잔액이 모자라면 422 `E2002`. 승인을 기다릴 이체도 접수할 때 확인한다. 거부된 요청은 저장하지 않아 같은 키로 다시 보낼 수 있다.
- **아직 없는 것**: 한도(`E2004`)는 W4에 만든다.

## 원장 기록 (ADR-0006)

`LedgerService`가 접수(승인 불필요) 또는 마지막 승인과 **같은 트랜잭션**에서 전표, 분개(차변·대변), 잔액을 쓴다.

- 우리 은행 코드는 환경변수 `PQC_BANK_CODE`(숫자 3자리, 기본 `999`는 이 프로젝트의 가상 코드)다. `to_bank_code`가 이 값이면 입금 계좌를 우리 DB에서 찾고, 없거나 동결이면 422 `E2012`, 출금 계좌와 같으면 400 `E1000`이다.
- 마지막 승인 때 잔액이 모자라거나 계좌가 동결이면 승인은 남고 이체는 `FAILED`가 된다. 이유는 `transfer_request.failure_code`에 있다.
- **계좌를 SQL로 직접 넣을 때** 잔액만 적으면 원장과 어긋난다. 처음 잔액은 `OPENING` 전표(차변 `GL-OPENING`, 대변 고객 계좌)와 함께 넣는다. 시험용 예는 `LedgerTestData.openAccount`에 있다.
- V3 마이그레이션은 기존 잔액에 `OPENING` 전표를 만들고, `APPROVED`에서 멈춰 있던 이체를 접수 순서대로 기록하거나 `FAILED`로 바꾼다. 원장 합계가 잔액보다 큰 계좌나 전표 없는 `POSTED`가 있으면 적용을 멈춘다.

잔액과 원장이 맞는지 보는 SQL(결과가 없어야 한다):

```sql
SELECT a.id, a.balance, COALESCE(SUM(CASE e.side WHEN 'CREDIT' THEN e.amount ELSE -e.amount END), 0) AS ledger
  FROM account a LEFT JOIN ledger_entry e ON e.account_id = a.id
 WHERE a.kind = 'CUSTOMER'
 GROUP BY a.id, a.balance
HAVING a.balance <> COALESCE(SUM(CASE e.side WHEN 'CREDIT' THEN e.amount ELSE -e.amount END), 0);
```

## 결재 API

`POST /v1/transfers/{transferId}/approvals` (명세: `docs/api/openapi.yaml`의 `decideApproval`)

- 결재자 ID는 W7(JWT) 전까지 개발용 헤더 `X-Dev-User-Id`로 보낸다. W7에서 지운다.
- **기본은 꺼져 있다**(요청하면 404). 임시 헤더가 배포에 열린 채 남지 않도록 설정 `pqc.dev-auth.enabled=true`일 때만 이 API가 열린다. 로컬에서 켜려면 앱을 실행하는 창에서 `bootRun` 전에 `$env:PQC_DEV_AUTH_ENABLED = "true"`를 실행한다.
- 결재 자격(활성 `CHECKER`, 출금 계좌와 같은 기업)은 이 헤더를 믿지 않고 DB로 확인한다.
- 오류는 `{"result_code": "...", "message": "..."}`로 답한다. 코드와 HTTP 상태는 `ErrorCode`, 명세의 표와 같다.

```powershell
# 예: 사용자 7이 이체 52001을 승인 (DB에 해당 이체와 사용자가 있어야 한다)
Invoke-RestMethod -Method Post -Uri http://localhost:8081/v1/transfers/52001/approvals `
  -Headers @{ "X-Dev-User-Id" = "7" } -ContentType "application/json" `
  -Body '{"decision":"APPROVED"}'
```
