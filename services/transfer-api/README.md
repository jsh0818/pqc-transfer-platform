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
