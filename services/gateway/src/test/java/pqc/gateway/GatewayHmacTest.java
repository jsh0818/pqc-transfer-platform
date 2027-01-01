package pqc.gateway;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import pqc.crypto.CryptoMode;
import pqc.gateway.GatewayProperties.TransferApiHmac;

/** 게이트웨이 → 이체 API 서명(ADR-0004, T15). 시험 값은 ADR의 표와 같고, 이체 API 쪽 시험에도 같은 값을 쓴다. */
class GatewayHmacTest {

    static final String KID = "gw-test";
    static final String KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // 바이트 0x00~0x1f, 시험 전용
    static final String BODY = "{\"amount\":\"1500000\",\"corporation_id\":1001,\"currency\":\"KRW\","
            + "\"from_account_no\":\"1002345678901\",\"idempotency_key\":\"ACME-20261123-000123\","
            + "\"memo\":\"11월 거래대금\",\"requested_at\":\"2026-11-23T05:50:12Z\","
            + "\"to_account_no\":\"1109876543210\",\"to_bank_code\":\"088\"}";
    static final String HASH = "61abbfab023c3289c0dd9020bb4a578cac1e0b03444dbfc67f3cab1b252cfd51";
    static final long TIMESTAMP = 1795413012L;
    static final String SIGNATURE = "v1=gw-test:7fc305dcc9a10def4ce3231431a1c0ae56ee7ca11b291e80f84b966a3c9cff06";

    static GatewayHmac hmac(Clock clock) {
        return GatewayHmac.of(new TransferApiHmac(KID, KEY), clock);
    }

    static String base64(int length) {
        return Base64.getEncoder().encodeToString(new byte[length]);
    }

    @Test
    void ADR_0004_시험_값과_같다() throws Exception {
        // 전문 규격 2-3 예시(키 순서·공백 그대로)를 게이트웨이가 넘기는 본문으로 만든다
        String example = """
                {
                  "idempotency_key": "ACME-20261123-000123",
                  "corporation_id": 1001,
                  "from_account_no": "1002345678901",
                  "to_bank_code": "088",
                  "to_account_no": "1109876543210",
                  "amount": "1500000",
                  "currency": "KRW",
                  "memo": "11월 거래대금",
                  "requested_at": "2026-11-23T05:50:12Z"
                }
                """;
        byte[] body = SigningInput.canonical(Fixtures.JSON.readTree(example));
        assertEquals(BODY, new String(body, StandardCharsets.UTF_8));
        assertEquals(253, body.length);
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(body));
        assertEquals(HASH, hash);

        assertEquals(Instant.parse("2026-11-23T05:50:12Z"), Instant.ofEpochSecond(TIMESTAMP));
        Clock clock = Clock.fixed(Instant.ofEpochSecond(TIMESTAMP), ZoneOffset.UTC);
        GatewayHmac.Headers headers = hmac(clock).sign("POST", "/v1/transfers",
                new VerifiedTransfer(1001, CryptoMode.HYBRID, body, hash));
        assertEquals("1795413012", headers.timestamp());
        assertEquals(SIGNATURE, headers.signature());
    }

    @Test
    void 서명_대상은_LF로_이은_일곱_줄이고_끝에_줄바꿈이_없다() {
        assertEquals("PQC-GW-HMAC-SHA256\nPOST\n/v1/transfers\n1001\nHYBRID\n" + HASH + "\n1795413012",
                GatewayHmac.signingInput("POST", "/v1/transfers", 1001, CryptoMode.HYBRID, HASH, TIMESTAMP));
    }

    @Test
    void 줄_하나만_달라도_서명이_달라진다() {
        GatewayHmac h = hmac(Fixtures.CLOCK);
        String base = h.signature("POST", "/v1/transfers", 1001, CryptoMode.HYBRID, HASH, TIMESTAMP);
        assertEquals(SIGNATURE, base);
        // 경로가 들어가서 이체 요청의 서명을 상태 조회에 다시 쓸 수 없다
        assertNotEquals(base, h.signature("POST", "/v1/transfers/52001/status", 1001, CryptoMode.HYBRID, HASH, TIMESTAMP));
        assertNotEquals(base, h.signature("GET", "/v1/transfers", 1001, CryptoMode.HYBRID, HASH, TIMESTAMP));
        assertNotEquals(base, h.signature("POST", "/v1/transfers", 1002, CryptoMode.HYBRID, HASH, TIMESTAMP));
        assertNotEquals(base, h.signature("POST", "/v1/transfers", 1001, CryptoMode.LEGACY, HASH, TIMESTAMP));
        assertNotEquals(base, h.signature("POST", "/v1/transfers", 1001, CryptoMode.HYBRID, "0".repeat(64), TIMESTAMP));
        assertNotEquals(base, h.signature("POST", "/v1/transfers", 1001, CryptoMode.HYBRID, HASH, TIMESTAMP + 1));
    }

    @Test
    void 키가_다르면_서명이_달라진다() {
        GatewayHmac other = GatewayHmac.of(new TransferApiHmac(KID, base64(32)), Fixtures.CLOCK);
        assertNotEquals(SIGNATURE, other.signature("POST", "/v1/transfers", 1001, CryptoMode.HYBRID, HASH, TIMESTAMP));
    }

    @Test
    void 서명_시각은_시계의_유닉스_초다() {
        GatewayHmac.Headers headers = hmac(Fixtures.CLOCK).sign("POST", "/v1/transfers",
                new VerifiedTransfer(1001, CryptoMode.PQC, new byte[0], HASH));
        assertEquals(Long.toString(Fixtures.NOW.getEpochSecond()), headers.timestamp());
    }

    /** 키 ID에 헤더(v1=키ID:hex)나 이체 API 키 목록(키ID:base64, 쉼표 구분)의 구분자가 들어가면 양쪽이 다르게 읽는다. */
    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "gw:test", "gw,test", "gw=test", "gw test", "GW-TEST", "gw_test",
            "abcdefghijklmnopqrstuvwxyz0123456"})
    void 키_ID_형식이_틀리면_시작하지_않는다(String kid) {
        assertThrows(IllegalStateException.class, () -> GatewayHmac.of(new TransferApiHmac(kid, KEY), Fixtures.CLOCK));
    }

    @Test
    void 키_ID는_32자까지() {
        assertDoesNotThrow(() -> GatewayHmac.of(new TransferApiHmac("a".repeat(32), KEY), Fixtures.CLOCK));
    }

    @Test
    void 키가_32바이트보다_짧으면_시작하지_않는다() {
        assertThrows(IllegalStateException.class,
                () -> GatewayHmac.of(new TransferApiHmac(KID, base64(31)), Fixtures.CLOCK));
        assertDoesNotThrow(() -> GatewayHmac.of(new TransferApiHmac(KID, base64(32)), Fixtures.CLOCK));
    }

    /** 환경변수가 없으면 application.yaml의 기본값(빈 값)이 들어온다. 다른 오류가 아니라 "설정 없음"으로 알린다. */
    @Test
    void 설정이_없으면_설정_없음으로_시작하지_않는다() {
        for (TransferApiHmac config : new TransferApiHmac[] {null, new TransferApiHmac(KID, null),
                new TransferApiHmac(KID, ""), new TransferApiHmac("", KEY), new TransferApiHmac(" ", " ")}) {
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> GatewayHmac.of(config, Fixtures.CLOCK));
            assertTrue(e.getMessage().contains("설정 없음"), e.getMessage());
        }
    }

    @Test
    void base64가_아닌_키는_키를_드러내지_않고_거부한다() {
        String key = "secret-key-not-base64!";
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> GatewayHmac.of(new TransferApiHmac(KID, key), Fixtures.CLOCK));
        assertFalse(e.getMessage().contains("secret"), e.getMessage());
        assertNull(e.getCause(), "원인 예외 메시지에 키 글자가 들어 있다");
    }

    /** 키는 표준 base64(+, /)로 읽는다. 이체 API도 같은 방식으로 읽어야 같은 키가 된다. */
    @Test
    void 키는_표준_base64로_읽는다() {
        byte[] raw = new byte[32];
        Arrays.fill(raw, (byte) 0xfb);
        String key = Base64.getEncoder().encodeToString(raw);
        assertTrue(key.contains("+") && key.contains("/"), key);
        assertDoesNotThrow(() -> GatewayHmac.of(new TransferApiHmac(KID, key), Fixtures.CLOCK));
    }

    /** 키가 어떤 표기(base64, hex 등)로도 나오지 않도록 전체 문자열을 비교한다. */
    @Test
    void 키는_toString에_나오지_않는다() {
        TransferApiHmac config = new TransferApiHmac(KID, KEY);
        GatewayProperties properties = new GatewayProperties(URI.create("http://transfer-api:8081"),
                Duration.ofMinutes(5), Duration.ofMinutes(10), Map.of(), config);
        assertEquals("TransferApiHmac[kid=gw-test]", config.toString());
        assertFalse(properties.toString().contains(KEY), properties.toString());
        assertEquals("GatewayHmac[kid=gw-test]", hmac(Fixtures.CLOCK).toString());
    }
}
