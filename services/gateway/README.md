# gateway

기업 시스템의 이체 요청을 받아 암호 모드, 시간, 서명, nonce, 형식을 검사한 뒤 이체 API로 넘기는 서비스다. DMZ에 있고 포트는 8080이다(`docs/infra/network.md` F1, F2, F3).
Spring Boot 4.1.3, Java 21이며 루트 Gradle 빌드에 들어 있다. 서명 검증은 `libs/crypto`를 쓴다.

## 검증 순서 (`POST /v1/transfers`)

`docs/api/message-spec.md` 5장의 1~5단계를 맡는다. 6단계(멱등성)부터는 이체 API가 맡는다.

| 단계 | 검사 | 실패 | 위협 |
| --- | --- | --- | --- |
| 0 | JSON 형식, 같은 키 중복, 정의되지 않은 항목, `security` 필수 항목과 쓸 수 없는 문자, 본문 32KB 이하 | `E1000` 400 | |
| 1 | `crypto_mode`가 허용 값이고 기업의 최저 모드 이상인가 | `E1003` 403 | T2 |
| 2 | `timestamp`가 서버 시각 앞뒤 5분 안인가 | `E1002` 401 | T3 |
| 3 | 서명의 kid가 그 기업의 것이고, 모드가 요구하는 서명이 모두 유효한가 | `E1001` 401 | T5, T2 |
| 4 | nonce를 처음 보는가. 서명 확인 뒤에 Redis에 10분 등록한다 | `E1002` 401 | T3 |
| 5 | `transfer` 항목이 `openapi.yaml` 스키마의 제약을 지키는가 | `E1000` 400 | |

- 본문은 32KB까지만 읽는다. `Content-Length`가 한도를 넘으면 읽지 않고 거부하고, 길이를 모르는 본문(chunked)도 한도까지만 읽는다.
- 등록되지 않은 기업은 서명을 확인할 수 없으므로 `E1001`이다.
- 모든 문자열에 제어 문자(U+0000~U+001F, U+007F~U+009F)와 짝 없는 서로게이트를 쓸 수 없다(`E1000`). NUL은 PostgreSQL에 저장할 수 없고, 짝 없는 서로게이트는 UTF-8로 바꿀 수 없어 이체 API로 넘길 때 `?`로 바뀐다(전문 규격 2-2절 끝).
- 없는 경로는 404, 허용되지 않은 메서드는 405로 답한다(본문은 `E1000`). 서버 오류(ERROR) 로그로 남기지 않는다.
- `E1001`~`E1003`의 응답 메시지는 모두 "요청을 확인할 수 없습니다"이다. 원인은 로그에만 남긴다(키·서명값·본문은 남기지 않고, 원인에 섞인 줄바꿈 등 제어 문자는 `?`로 바꿔 로그 위조를 막는다).
- Redis나 이체 API에 닿지 못하면 통과시키지 않고 `E9000` 500으로 답한다. Redis는 연결·응답 2초가 지나면 끊는다(기본 60초면 Redis가 멈췄을 때 요청 스레드가 모두 묶인다).
- 서명 대상: 본문에서 `security.signatures`만 뺀 객체를 RFC 8785(JCS)로 정규화한 UTF-8 바이트(`SigningInput`).

## 이체 API로 넘기는 형식

검증을 통과하면 아래처럼 넘긴다. 이체 API의 2xx·4xx JSON 응답(`application/json`, `application/*+json`)은 상태 코드와 본문을 그대로 돌려준다. 5xx, 그 밖의 상태, JSON이 아닌 응답은 내부 오류 내용이 섞일 수 있어 기업에 넘기지 않고 `E9000`으로 답한다(로그에는 상태와 형식만 남긴다). 연결 2초, 응답 10초가 지나도 `E9000`이다.
401도 `E9000`이다. 이체 API가 게이트웨이 서명을 거부한 것이라 기업 잘못이 아니라 키·시계 설정 오류나 내부망의 위조 신호다(ADR-0004).
4xx인데 본문에 `result_code`(빈 값이 아닌 문자열)가 없어도 `E9000`이다. 경로·메서드가 어긋나 Spring 기본 오류 본문(`timestamp`, `status`, `error`, `path`)이 온 것이라 게이트웨이나 설정 문제다(#30 리뷰). 2xx JSON은 `result_code`가 없어도 그대로 넘기고 로그에 경고만 남긴다(본문은 남기지 않는다). 2xx는 이체가 이미 접수됐다는 뜻이기 때문이다. 기업이 규격대로 같은 `idempotency_key`로 재시도하면 `E2001`로 안전하지만(`docs/api/message-spec.md` 4장 `E9000`), 규격과 달리 새 키로 보내면 이중 이체가 된다. JSON이 아닌 2xx는 내용을 알 수 없어 위처럼 `E9000`이다.

```
POST {TRANSFER_API_URL}/v1/transfers
Content-Type: application/json
X-Pqc-Corporation-Id: 1001          # 서명으로 확인된 기업
X-Pqc-Crypto-Mode: HYBRID           # transfer_request.crypto_mode_used
X-Pqc-Request-Hash: <64자 hex>       # 본문 바이트의 SHA-256, transfer_request.request_hash
X-Pqc-Gateway-Timestamp: 1795413012 # 게이트웨이가 서명한 시각(유닉스 초)
X-Pqc-Gateway-Signature: v1=<키 ID>:<64자 hex>   # 게이트웨이 서명(아래)
본문: transfer 객체를 JCS(RFC 8785)로 정규화한 UTF-8 바이트
```

- 게이트웨이 서명(ADR-0004, T15): 이체 API의 8081에는 어드민(F7)도 닿으므로, 게이트웨이가 보낸 요청인지 확인하게 한다. 아래 일곱 줄을 LF로 이은 UTF-8 문자열(마지막 줄 뒤 줄바꿈 없음)을 공유 키로 HMAC-SHA256 서명한다(`GatewayHmac`). 경로가 들어가서 이체 요청의 서명을 상태 조회에 다시 쓸 수 없다. 이체 API는 같은 키로 다시 계산해 확인하고, 틀리면 401로 답한다(ADR-0004 확인 순서 1~5, #30). 시험 값은 ADR의 표와 같다(`GatewayHmacTest`).
  ```
  PQC-GW-HMAC-SHA256
  POST
  /v1/transfers
  <X-Pqc-Corporation-Id 값>
  <X-Pqc-Crypto-Mode 값>
  <X-Pqc-Request-Hash 값>
  <X-Pqc-Gateway-Timestamp 값>
  ```

- 요청 해시에는 `security`(nonce, timestamp)가 들어가지 않는다. 같은 이체를 재시도하면(같은 `idempotency_key`, 같은 `transfer`) 해시가 같고, 내용이 하나라도 다르면 해시가 달라진다. 이체 API는 "같은 키에 다른 내용"을 정상 재시도와 구별할 수 있다.
- 본문을 정규화한 바이트 그대로 보내므로, 이체 API는 JCS 없이 받은 본문의 SHA-256만 계산해 헤더와 같은지 볼 수 있다. 기업이 보낸 키 순서·공백과 상관없이 같은 이체는 같은 본문이 된다.

## 설정 (환경변수)

| 변수 | 뜻 |
| --- | --- |
| `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD` | nonce 저장소. 비밀번호가 없거나 비어 있으면 시작하지 않는다(T9) |
| `TRANSFER_API_URL` | 이체 API 주소(기본 `http://localhost:8081`). 경로는 붙이지 않는다(게이트웨이 서명에 경로 `/v1/transfers`가 들어간다) |
| `GATEWAY_TRANSFER_API_HMAC_KID` | 게이트웨이 서명 키 ID. 영문 소문자, 숫자, `-`로 1~32자(헤더와 이체 API 키 목록의 구분자 `:` `,`가 섞이지 않게) |
| `GATEWAY_TRANSFER_API_HMAC_KEY` | 게이트웨이 서명 키. 32바이트 이상 무작위 값의 base64. 이체 API에도 같은 키 ID와 키를 넣는다(`PQC_GATEWAY_HMAC_KEYS=<키 ID>:<base64>`). 키 ID나 키가 없으면 시작하지 않는다(T9) |
| `GATEWAY_CORPORATIONS_<기업ID>_FLOOR` | 기업의 최저 모드 `LEGACY`, `HYBRID`, `PQC` |
| `GATEWAY_CORPORATIONS_<기업ID>_KIDS` | 기업의 서명 키 번호(쉼표로 구분) |
| `CRYPTO_KEY_<KID>_ALG`, `CRYPTO_KEY_<KID>_PUBLIC` | 기업 공개키(`libs/crypto`의 `EnvKeyProvider`. X.509 DER을 base64로) |

게이트웨이는 DB에 닿지 못하므로(DMZ) 기업 정보를 설정으로 받는다.

`TRANSFER_API_URL`이 `http(s)://호스트:포트` 형식이 아니거나 경로·쿼리가 붙어 있으면(예: `http://transfer-api:8081/api`) 시작하지 않는다. 실제 경로는 `/api/v1/transfers`인데 게이트웨이 서명에는 `/v1/transfers`가 들어가 모든 요청이 이체 API의 401 → `E9000`이 되기 때문이다(#31 리뷰). 끝의 `/` 하나는 받는다.
사용자 정보가 붙어 있어도(예: `http://svc:비밀번호@transfer-api:8081`) 시작하지 않는다. 연결에 실패하면 예외 메시지에 주소 전체가 들어가 `E9000` 로그에 비밀번호가 남기 때문이다(T9).

시작할 때 키 설정을 확인하고, 틀리면 시작하지 않는다(설정 실수가 요청마다 `E1001`로만 보여 공격과 구별되지 않는 것을 막는다).
- 모든 기업에 kid가 1개 이상 있고, 모든 kid의 공개키를 읽을 수 있어야 한다.
- 기업 서명 키는 ADR-0001 강도여야 한다(RSA 2048비트 이상, ML-DSA-65). RSA 공개 지수는 65537 이상 2^256 미만의 홀수여야 한다(FIPS 186-5, e=1이면 누구나 서명을 만들 수 있다). 약한 키로도 서명과 검증은 되므로 따로 본다. ML-KEM처럼 서명 키가 아닌 키도 막는다.
- 게이트웨이 서명 키 ID가 형식에 맞고, 키가 base64이고 32바이트 이상이어야 한다. 오류 메시지에 키를 넣지 않는다.
- 서로 다른 kid가 같은 공개키를 가리키면 안 된다. 같은 kid를 두 기업에 넣거나, 환경변수 이름이 겹치는 kid(`EnvKeyProvider`는 대소문자와 `-`, `.`, `_`를 구분하지 않는다. 예: `acme-rsa`와 `ACME.RSA`)를 쓰면 한 기업의 키로 다른 기업 요청을 서명할 수 있게 된다. RSA는 인코딩(OID, NULL 파라미터)이나 공개 지수가 달라도 모듈러스가 같으면 같은 키로 본다.

## 시험

```bash
./gradlew :services:gateway:test     # 루트에서. Windows: gradlew.bat :services:gateway:test
```

Redis와 이체 API 없이 돈다(시험용 저장소와 가짜 이체 API를 쓴다). 위협별 시험은 `RequestVerifierTest`의 `T2_다운그레이드`, `T3_재전송`, `T5_변조와_인증`에 있다.

## 알려진 한계

- **최저 모드와 등록 여부가 짐작될 수 있다.** 모드 검사(1단계)를 서명 검사(3단계)보다 먼저 해서 키가 없는 요청에 PQC 서명 검증을 하지 않는다(부하를 줄임). 대신 응답이 `E1003`(403)과 `E1001`(401)로 갈려서, 키가 없는 사람도 낮은 모드로 보내 보면 그 기업의 최저 모드를 짐작할 수 있다. 등록되지 않은 기업이 `E1001`인 것도 같은 성격이다. 외부 메시지는 같다(전문 규격 4장 외부 응답 정책).
- **재시도할 때는 nonce를 새로 만든다.** Redis 응답이 2초를 넘겨 `E9000`이 나도 그 nonce가 Redis에 늦게 저장될 수 있다. 같은 nonce로 재시도하면 `E1002`가 되므로, 기업은 nonce·timestamp는 새로, `idempotency_key`와 `transfer`는 그대로 보내야 한다(전문 규격 1장).

## 아직 안 한 것

- 복호화와 세션(`session_id`): 키 교환 API가 아직 없다. 지금은 형식만 확인한다. 세션 키 캐시와 함께 W5에 한다.
- 이체 상태 조회: 방식은 `#18`에서 정했다(서명 인증 POST, 전문 규격). 이체 API로 넘길 때 게이트웨이 서명도 같은 형식이고 경로만 `/v1/transfers/{id}/status`다.
- 기업 정보를 설정 대신 이체 API에서 조회하기: 정책 변경(T13)이 바로 반영되어야 할 때 `CorporationDirectory` 구현만 바꾼다.
- 게이트웨이와 이체 API 사이 상호 TLS: 선택 범위. 지금은 게이트웨이 서명(ADR-0004)만 쓴다.
- Dockerfile과 Compose 등록.
