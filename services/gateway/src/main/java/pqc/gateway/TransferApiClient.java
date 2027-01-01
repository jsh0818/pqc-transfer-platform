package pqc.gateway;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 검증을 통과한 요청을 이체 API(F2, 8081)로 넘긴다.
 * 이체 API의 2xx·4xx JSON 응답(접수 결과, E2xxx)은 상태 코드와 본문을 그대로 돌려준다.
 * 5xx나 JSON이 아닌 응답은 내부 오류 내용이 섞일 수 있어 기업에 넘기지 않고 E9000으로 바꾼다.
 * 401은 이체 API가 게이트웨이 서명을 거부한 것이라(기업 잘못이 아니라 키·시계 설정 오류나 내부 위조) E9000으로 바꾼다.
 * 4xx인데 본문에 result_code가 없으면(Spring 기본 404 본문 등) 전문 규격의 오류가 아니라 경로·설정 문제이므로 E9000으로 바꾼다.
 * 2xx JSON은 result_code가 없어도 넘기고 로그에 경고만 남긴다. 2xx는 이체가 이미 접수됐다는 뜻이라서다. 기업이 규격대로 같은 idempotency_key로
 * 재시도하면 E2001로 안전하지만, 규격과 달리 새 키로 보내면 이중 이체가 된다. JSON이 아닌 2xx는 내용을 알 수 없어 E9000이다.
 *
 * 넘기는 형식(이체 API와 맞출 것):
 * <pre>
 * POST {transferApiUrl}/v1/transfers
 * X-Pqc-Corporation-Id: 서명으로 확인된 기업 ID
 * X-Pqc-Crypto-Mode:    LEGACY | HYBRID | PQC
 * X-Pqc-Request-Hash:   본문 바이트의 SHA-256(hex). 같은 이체를 재시도하면 같은 값
 * X-Pqc-Gateway-Timestamp, X-Pqc-Gateway-Signature: 게이트웨이 서명(GatewayHmac, ADR-0004)
 * 본문: transfer 객체를 JCS(RFC 8785)로 정규화한 UTF-8 바이트
 * </pre>
 */
public interface TransferApiClient {

    /** 이체 접수 경로. 게이트웨이 서명에도 이 값이 들어가므로 TRANSFER_API_URL에는 경로를 붙이지 않는다. */
    String TRANSFERS_PATH = "/v1/transfers";

    ResponseEntity<String> forward(VerifiedTransfer transfer);

    /**
     * TRANSFER_API_URL을 확인한다. 틀리면 게이트웨이가 시작하지 않는다(설정 실수가 요청마다 이체 API의 401 → E9000으로만 보이지 않게).
     * 경로나 쿼리가 있으면 실제로 가는 경로(예 /api/v1/transfers)와 게이트웨이 서명의 경로(/v1/transfers)가 달라진다.
     * 사용자 정보(user:pw@)가 있으면 받지 않는다. 연결에 실패하면 RestClient 예외 메시지에 주소 전체가 들어가고,
     * 그 예외가 E9000의 원인으로 스택과 함께 로그에 남는다(T9).
     * 오류 메시지에 주소를 넣지 않는다(주소에 사용자 정보가 들어 있을 수 있음, T9).
     */
    static String baseUrl(URI url) {
        if (url == null || !("http".equals(url.getScheme()) || "https".equals(url.getScheme())) || url.getHost() == null) {
            throw new IllegalStateException("이체 API 주소 형식 오류(TRANSFER_API_URL): http(s)://호스트:포트 형식이어야 함");
        }
        if (url.getRawUserInfo() != null) {
            throw new IllegalStateException("이체 API 주소에 사용자 정보를 넣을 수 없음(TRANSFER_API_URL): 연결 오류 로그에 남음");
        }
        String path = url.getRawPath();
        if (!(path == null || path.isEmpty() || "/".equals(path)) || url.getRawQuery() != null
                || url.getRawFragment() != null) {
            throw new IllegalStateException("이체 API 주소에 경로·쿼리를 붙일 수 없음(TRANSFER_API_URL): 게이트웨이 서명에 경로가 들어감");
        }
        return url.toString();
    }

    static TransferApiClient rest(RestClient client, GatewayHmac hmac) {
        return transfer -> {
            GatewayHmac.Headers signed = hmac.sign("POST", TRANSFERS_PATH, transfer);
            ResponseEntity<String> reply;
            try {
                reply = client.post()
                        .uri(TRANSFERS_PATH)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("X-Pqc-Corporation-Id", Long.toString(transfer.corporationId()))
                        .header("X-Pqc-Crypto-Mode", transfer.mode().name())
                        .header("X-Pqc-Request-Hash", transfer.requestHash())
                        .header(GatewayHmac.TIMESTAMP_HEADER, signed.timestamp())
                        .header(GatewayHmac.SIGNATURE_HEADER, signed.signature())
                        .body(transfer.transferBody()) // 바이트로 보낸다(문자 인코딩 설정에 따라 한글이 바뀌지 않게)
                        .exchange((request, response) -> ResponseEntity.status(response.getStatusCode())
                                .headers(h -> h.setContentType(response.getHeaders().getContentType()))
                                .body(new String(response.getBody().readAllBytes(), StandardCharsets.UTF_8)));
            } catch (RestClientException e) {
                throw new GatewayException(ResultCode.E9000, "이체 API 호출 실패", e);
            }
            return relay(reply);
        };
    }

    /**
     * 2xx·4xx(401 제외)이고 JSON(application/json, application/*+json)인 응답만 그대로 돌려준다. 나머지는 E9000.
     * 4xx는 본문이 result_code(빈 값이 아닌 문자열)가 있는 JSON 객체일 때만 넘긴다. 2xx는 없으면 경고 로그만 남긴다.
     */
    static ResponseEntity<String> relay(ResponseEntity<String> reply) {
        HttpStatusCode status = reply.getStatusCode();
        if (status.value() == 401) {
            // 이체 API가 게이트웨이 서명을 거부함(ADR-0004). 기업 요청은 이미 검증을 통과했으므로 우리 내부 문제다
            throw new GatewayException(ResultCode.E9000, "이체 API가 게이트웨이 서명을 거부함: 상태 401");
        }
        MediaType type = reply.getHeaders().getContentType();
        boolean json = type != null && "application".equals(type.getType())
                && ("json".equals(type.getSubtype()) || "json".equals(type.getSubtypeSuffix()));
        if (!(status.is2xxSuccessful() || status.is4xxClientError()) || !json) {
            // 본문은 로그에도 남기지 않는다(이체 내용이나 내부 오류가 섞여 있을 수 있음)
            throw new GatewayException(ResultCode.E9000, "이체 API 응답을 넘기지 않음: 상태 " + status.value() + ", 형식 " + type);
        }
        if (!hasResultCode(reply.getBody())) {
            if (status.is4xxClientError()) {
                // 접수 API가 없는 경로·메서드면 Spring 기본 본문(timestamp, status, error, path)이 온다. 게이트웨이나 설정 문제다
                throw new GatewayException(ResultCode.E9000, "이체 API 4xx 응답에 result_code 없음: 상태 " + status.value());
            }
            // 이체 API가 명세(TransferResponse의 result_code 필수)를 어긴 것. 본문은 남기지 않는다
            LoggerFactory.getLogger(TransferApiClient.class)
                    .warn("이체 API 2xx 응답에 result_code 없음(그대로 넘김): 상태 {}", status.value());
        }
        return ResponseEntity.status(status).contentType(type).body(reply.getBody());
    }

    /** 파싱 오류는 원인으로 붙이지 않는다(Jackson 메시지에 본문 일부가 들어가 로그에 남는다). */
    private static boolean hasResultCode(String body) {
        JsonNode code;
        try {
            code = JsonMapper.shared().readTree(body == null ? "" : body).get("result_code");
        } catch (JacksonException e) {
            return false;
        }
        return code != null && code.isString() && !code.asString().isBlank();
    }
}
