package pqc.gateway;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.URI;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * TRANSFER_API_URL에 경로·쿼리가 있으면 게이트웨이 서명의 경로와 실제 경로가 달라지므로 시작하지 않는다(#31 리뷰).
 * 사용자 정보가 있어도 로그에 남으므로 시작하지 않는다(#33 리뷰).
 */
class TransferApiUrlTest {

    @ParameterizedTest
    @ValueSource(strings = {"http://transfer-api:8081", "http://transfer-api:8081/", "https://transfer-api"})
    void 경로_없는_주소는_받는다(String url) {
        assertEquals(url, TransferApiClient.baseUrl(URI.create(url)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://transfer-api:8081/api",
            "http://transfer-api:8081/v1/transfers",
            "http://transfer-api:8081//",
            "http://transfer-api:8081?a=b",
            "http://transfer-api:8081?",
            "http://transfer-api:8081/?a=b",
            "http://transfer-api:8081#x",
    })
    void 경로_쿼리가_있으면_시작하지_않는다(String url) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> TransferApiClient.baseUrl(URI.create(url)));
        assertEquals("이체 API 주소에 경로·쿼리를 붙일 수 없음(TRANSFER_API_URL): 게이트웨이 서명에 경로가 들어감",
                e.getMessage());
    }

    /** Compose에서 TRANSFER_API_URL=만 쓰면 빈 주소가 들어온다. */
    @ParameterizedTest
    @ValueSource(strings = {"", "transfer-api:8081", "ftp://transfer-api:8081", "http:/v1", "/v1/transfers"})
    void http_주소가_아니면_시작하지_않는다(String url) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> TransferApiClient.baseUrl(URI.create(url)));
        assertEquals("이체 API 주소 형식 오류(TRANSFER_API_URL): http(s)://호스트:포트 형식이어야 함", e.getMessage());
    }

    @Test
    void 주소가_없으면_시작하지_않는다() {
        assertThrows(IllegalStateException.class, () -> TransferApiClient.baseUrl(null));
    }

    @Test
    void 오류_메시지에_주소를_넣지_않는다() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> TransferApiClient.baseUrl(URI.create("http://svc:secret-pw@transfer-api:8081/api")));
        assertFalse(e.getMessage().contains("secret-pw"), e.getMessage());
        assertFalse(e.getMessage().contains("/api"), e.getMessage());
    }

    /**
     * 경로가 없어도 사용자 정보가 있으면 시작하지 않는다(#33 리뷰). 연결에 실패하면 RestClient 예외 메시지에 주소 전체가 들어가고
     * E9000 로그에 원인으로 남는다(T9).
     */
    @ParameterizedTest
    @ValueSource(strings = {
            "http://svc:secret-pw@transfer-api:8081",
            "http://svc:secret-pw@transfer-api:8081/",
            "https://svc:secret-pw@transfer-api",
            "http://svc@transfer-api:8081",
            "http://svc:@transfer-api:8081",
    })
    void 사용자_정보가_있으면_시작하지_않는다(String url) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> TransferApiClient.baseUrl(URI.create(url)));
        assertEquals("이체 API 주소에 사용자 정보를 넣을 수 없음(TRANSFER_API_URL): 연결 오류 로그에 남음", e.getMessage());
        assertFalse(e.getMessage().contains("secret-pw"), e.getMessage());
    }

    /** 확인은 이체 API 클라이언트를 만들 때(시작할 때) 한다. */
    @Test
    void 시작할_때_주소를_확인한다() {
        GatewayHmac hmac = GatewayHmacTest.hmac(Fixtures.CLOCK);
        assertThrows(IllegalStateException.class,
                () -> new GatewayConfig().transferApiClient(properties("http://transfer-api:8081/api"), hmac));
        assertThrows(IllegalStateException.class,
                () -> new GatewayConfig().transferApiClient(properties("http://svc:secret-pw@transfer-api:8081"), hmac));
        assertDoesNotThrow(() -> new GatewayConfig().transferApiClient(properties("http://transfer-api:8081"), hmac));
    }

    private static GatewayProperties properties(String url) {
        return new GatewayProperties(URI.create(url), Duration.ofMinutes(5), Duration.ofMinutes(10), null, null);
    }
}
