package pqc.transfer.gateway;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

/** docs/adr/0004-gateway-to-transfer-api-hmac.md "시험 값" 표를 그대로 옮긴 값. 시험 전용 키다. */
final class AdrTestVector {

	static final String KEYS = "gw-test:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // 바이트 0x00~0x1f
	static final String BODY_JSON = "{\"amount\":\"1500000\",\"corporation_id\":1001,\"currency\":\"KRW\","
			+ "\"from_account_no\":\"1002345678901\",\"idempotency_key\":\"ACME-20261123-000123\","
			+ "\"memo\":\"11월 거래대금\",\"requested_at\":\"2026-11-23T05:50:12Z\",\"to_account_no\":\"1109876543210\","
			+ "\"to_bank_code\":\"088\"}";
	static final byte[] BODY = BODY_JSON.getBytes(StandardCharsets.UTF_8);
	static final String REQUEST_HASH = "61abbfab023c3289c0dd9020bb4a578cac1e0b03444dbfc67f3cab1b252cfd51";
	static final String METHOD = "POST";
	static final String PATH = "/v1/transfers";
	static final String CORPORATION_ID = "1001";
	static final String MODE = "HYBRID";
	static final long TIMESTAMP = 1795413012L; // 2026-11-23T05:50:12Z
	static final String SIGNATURE = "v1=gw-test:7fc305dcc9a10def4ce3231431a1c0ae56ee7ca11b291e80f84b966a3c9cff06";

	private AdrTestVector() {
	}

	static GatewayRequestVerifier.Headers headers() {
		return new GatewayRequestVerifier.Headers(CORPORATION_ID, MODE, REQUEST_HASH, Long.toString(TIMESTAMP), SIGNATURE);
	}

	/** 서명 시각에서 offsetSeconds만큼 떨어진 고정 시계. */
	static Clock clockAt(long offsetSeconds) {
		return Clock.fixed(Instant.ofEpochSecond(TIMESTAMP + offsetSeconds), ZoneOffset.UTC);
	}

	static GatewayRequestVerifier verifier(long offsetSeconds) {
		return new GatewayRequestVerifier(GatewayHmacKeys.parse(KEYS), clockAt(offsetSeconds));
	}
}
