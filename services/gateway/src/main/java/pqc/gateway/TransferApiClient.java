package pqc.gateway;

import java.nio.charset.StandardCharsets;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * 검증을 통과한 요청을 이체 API(F2, 8081)로 넘긴다.
 * 이체 API의 2xx·4xx JSON 응답(접수 결과, E2xxx)은 상태 코드와 본문을 그대로 돌려준다.
 * 5xx나 JSON이 아닌 응답은 내부 오류 내용이 섞일 수 있어 기업에 넘기지 않고 E9000으로 바꾼다.
 * 401은 이체 API가 게이트웨이 서명을 거부한 것이라(기업 잘못이 아니라 키·시계 설정 오류나 내부 위조) E9000으로 바꾼다.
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

    /** 2xx·4xx(401 제외)이고 JSON(application/json, application/*+json)인 응답만 그대로 돌려준다. 나머지는 E9000. */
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
        return ResponseEntity.status(status).contentType(type).body(reply.getBody());
    }
}
