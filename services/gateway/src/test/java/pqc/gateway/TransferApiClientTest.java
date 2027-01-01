package pqc.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.test.json.JsonCompareMode;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import pqc.crypto.CryptoMode;

@ExtendWith(OutputCaptureExtension.class)
class TransferApiClientTest {

    final GatewayHmac hmac = GatewayHmacTest.hmac(Fixtures.CLOCK);
    MockRestServiceServer server;
    TransferApiClient client;
    final VerifiedTransfer transfer = new VerifiedTransfer(1001, CryptoMode.HYBRID,
            "{\"amount\":\"1500000\"}".getBytes(StandardCharsets.UTF_8), "ab".repeat(32));

    @BeforeEach
    void setUp() {
        RestClient.Builder builder = RestClient.builder().baseUrl("http://transfer-api:8081");
        server = MockRestServiceServer.bindTo(builder).build();
        client = TransferApiClient.rest(builder.build(), hmac);
    }

    @Test
    void 확인된_기업_모드_해시를_헤더로_transfer를_본문으로_넘긴다() {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(header("X-Pqc-Corporation-Id", "1001"))
                .andExpect(header("X-Pqc-Crypto-Mode", "HYBRID"))
                .andExpect(header("X-Pqc-Request-Hash", "ab".repeat(32)))
                .andExpect(header("X-Pqc-Gateway-Timestamp", Long.toString(Fixtures.NOW.getEpochSecond())))
                .andExpect(content().json("{\"amount\":\"1500000\"}", JsonCompareMode.STRICT))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"result_code\":\"0000\"}"));

        var response = client.forward(transfer);
        assertEquals(201, response.getStatusCode().value());
        assertEquals("{\"result_code\":\"0000\"}", response.getBody());
        server.verify();
    }

    /** 이체 API가 받은 메서드·경로·헤더 값만으로 같은 서명을 다시 계산할 수 있어야 한다(ADR-0004 확인 순서 4). */
    @Test
    void 게이트웨이_서명은_실제로_보낸_메서드_경로_헤더_값으로_만든다() {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andExpect(request -> {
                    HttpHeaders h = request.getHeaders();
                    String signature = h.getFirst("X-Pqc-Gateway-Signature");
                    assertTrue(signature.matches("v1=gw-test:[0-9a-f]{64}"), signature);
                    assertEquals(hmac.signature(request.getMethod().name(), request.getURI().getRawPath(),
                            Long.parseLong(h.getFirst("X-Pqc-Corporation-Id")),
                            CryptoMode.valueOf(h.getFirst("X-Pqc-Crypto-Mode")),
                            h.getFirst("X-Pqc-Request-Hash"),
                            Long.parseLong(h.getFirst("X-Pqc-Gateway-Timestamp"))), signature);
                    assertNull(request.getURI().getRawQuery());
                })
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON).body("{}"));
        client.forward(transfer);
        server.verify();
    }

    /** 401은 이체 API가 게이트웨이 서명을 거부한 것이다. 기업 잘못이 아니므로 그대로 넘기지 않는다(ADR-0004). */
    @ParameterizedTest
    @CsvSource({"application/json", "application/problem+json"})
    void 이체_API의_401은_기업에_넘기지_않고_E9000(String type) {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andRespond(withStatus(HttpStatus.UNAUTHORIZED).contentType(MediaType.parseMediaType(type))
                        .body("{\"error\":\"gateway signature mismatch\"}"));
        GatewayException e = assertThrows(GatewayException.class, () -> client.forward(transfer));
        assertEquals(ResultCode.E9000, e.code());
        assertTrue(e.getMessage().contains("401"), e.getMessage());
        assertFalse(e.getMessage().contains("mismatch"), e.getMessage());
    }

    @Test
    void 본문은_받은_바이트_그대로_UTF_8로_넘긴다() {
        byte[] body = "{\"memo\":\"11월 대금 🙂\"}".getBytes(StandardCharsets.UTF_8);
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andExpect(content().bytes(body))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON).body("{}"));
        client.forward(new VerifiedTransfer(1001, CryptoMode.LEGACY, body, "cd".repeat(32)));
        server.verify();
    }

    @Test
    void 이체_API의_4xx_JSON은_예외가_아니라_그대로_돌려준다() {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andRespond(withStatus(HttpStatus.CONFLICT).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"result_code\":\"E2007\"}"));
        var response = client.forward(transfer);
        assertEquals(409, response.getStatusCode().value());
        assertEquals(MediaType.APPLICATION_JSON, response.getHeaders().getContentType());
        assertEquals("{\"result_code\":\"E2007\"}", response.getBody());
    }

    @Test
    void problem_json처럼_json으로_끝나는_형식도_그대로_돌려준다() {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andRespond(withStatus(HttpStatus.UNPROCESSABLE_CONTENT).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                        .body("{\"result_code\":\"E2002\"}"));
        var response = client.forward(transfer);
        assertEquals(422, response.getStatusCode().value());
        assertEquals(MediaType.APPLICATION_PROBLEM_JSON, response.getHeaders().getContentType());
    }

    /** 5xx, 3xx, JSON이 아닌 응답, 형식 없는 응답은 내부 내용이 섞일 수 있어 넘기지 않는다. */
    @ParameterizedTest
    @CsvSource({
            "500, application/json",
            "503, application/json",
            "302, application/json",
            "400, text/html",
            "201, text/plain",
            "201, ''",
    })
    void 넘기면_안_되는_응답은_E9000(int status, String type) {
        var response = withStatus(HttpStatusCode.valueOf(status)).body("{\"trace\":\"at pqc.transfer...\"}");
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andRespond(type.isEmpty() ? response : response.contentType(MediaType.parseMediaType(type)));
        GatewayException e = assertThrows(GatewayException.class, () -> client.forward(transfer));
        assertEquals(ResultCode.E9000, e.code());
        assertFalse(e.getMessage().contains("trace"), e.getMessage());
    }

    /**
     * 4xx인데 result_code가 없으면 전문 규격의 오류가 아니다(#30 리뷰). Spring 기본 404 본문이 그대로 기업에 가지 않게 한다.
     * 본문은 메시지에도, 원인 예외에도 남기지 않는다(Jackson 파싱 오류 메시지에는 본문 일부가 들어간다).
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "404 | {\"timestamp\":\"2026-12-03T10:00:00Z\",\"status\":404,\"error\":\"Not Found\",\"path\":\"/v1/transfers\"}",
            "405 | {\"status\":405,\"error\":\"Method Not Allowed\"}",
            "400 | {\"result_code\":null,\"secret\":\"internal\"}",
            "400 | {\"result_code\":1000,\"secret\":\"internal\"}",
            "400 | {\"result_code\":\"\",\"secret\":\"internal\"}",
            "400 | {\"result_code\":\"  \",\"secret\":\"internal\"}",
            "400 | {\"result_code\":{\"secret\":\"internal\"}}",
            "400 | [{\"result_code\":\"E1000\",\"secret\":\"internal\"}]",
            "400 | {\"result_code\":\"E1000\",\"secret\":\"internal\"",
            "400 | not json secret internal",
            "400 | ''",
    })
    void 이체_API의_4xx에_result_code가_없으면_E9000(int status, String body) {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andRespond(withStatus(HttpStatusCode.valueOf(status)).contentType(MediaType.APPLICATION_JSON).body(body));
        GatewayException e = assertThrows(GatewayException.class, () -> client.forward(transfer));
        assertEquals(ResultCode.E9000, e.code());
        assertEquals("이체 API 4xx 응답에 result_code 없음: 상태 " + status, e.getMessage());
        assertNull(e.getCause());
    }

    /**
     * 2xx는 이체가 이미 접수됐다는 뜻이라 result_code가 없어도 E9000(실패)로 바꾸지 않는다.
     * 같은 키로 재시도하면 E2001로 안전하지만, 실패로 답했을 때 기업이 규격과 달리 새 idempotency_key로 보내면 이중 이체가 된다.
     * 명세 위반은 경고 로그로 찾는다(본문은 남기지 않음).
     */
    @Test
    void 이체_API의_2xx는_result_code가_없어도_그대로_돌려주고_경고를_남긴다(CapturedOutput output) {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"transfer_id\":1,\"secret\":\"internal\"}"));
        var response = client.forward(transfer);
        assertEquals(201, response.getStatusCode().value());
        assertEquals("{\"transfer_id\":1,\"secret\":\"internal\"}", response.getBody());
        assertTrue(output.getOut().contains("이체 API 2xx 응답에 result_code 없음(그대로 넘김): 상태 201"), output.getOut());
        assertFalse(output.getAll().contains("internal"), output.getAll());
    }

    @Test
    void 이체_API의_2xx에_result_code가_있으면_경고하지_않는다(CapturedOutput output) {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"result_code\":\"0000\"}"));
        client.forward(transfer);
        assertFalse(output.getAll().contains("result_code 없음"), output.getAll());
    }

    /** TRANSFER_API_URL 끝의 /는 받으므로(TransferApiUrlTest), 실제 경로가 //v1/transfers가 되지 않는지 본다. */
    @Test
    void 주소_끝에_슬래시가_있어도_경로는_v1_transfers() {
        RestClient.Builder builder = RestClient.builder()
                .baseUrl(TransferApiClient.baseUrl(URI.create("http://transfer-api:8081/")));
        MockRestServiceServer slash = MockRestServiceServer.bindTo(builder).build();
        slash.expect(request -> assertEquals("/v1/transfers", request.getURI().getRawPath()))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"result_code\":\"0000\"}"));
        var response = TransferApiClient.rest(builder.build(), hmac).forward(transfer);
        assertEquals(201, response.getStatusCode().value());
        slash.verify();
    }

    @Test
    void 연결_실패는_E9000() {
        server.expect(requestTo("http://transfer-api:8081/v1/transfers"))
                .andRespond(withException(new IOException("connection refused")));
        assertEquals(ResultCode.E9000, assertThrows(GatewayException.class, () -> client.forward(transfer)).code());
    }
}
