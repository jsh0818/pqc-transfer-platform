package pqc.transfer.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import pqc.transfer.gateway.GatewayAuthException.Reason;
import pqc.transfer.gateway.GatewayRequestVerifier.Headers;
import pqc.transfer.gateway.GatewayRequestVerifier.Verified;

/** ADR-0004 확인 순서 1~5. 시험 값 표와 같은 결과를 내는지 본다(게이트웨이 구현과 맞추는 기준). */
class GatewayRequestVerifierTest {

	Headers with(String corporationId, String mode, String hash, String timestamp, String signature) {
		return new Headers(corporationId, mode, hash, timestamp, signature);
	}

	Reason failure(GatewayRequestVerifier verifier, String method, String path, Headers headers) {
		return assertThrows(GatewayAuthException.class, () -> verifier.verifyHeaders(method, path, headers)).getReason();
	}

	Reason failure(Headers headers) {
		return failure(AdrTestVector.verifier(0), AdrTestVector.METHOD, AdrTestVector.PATH, headers);
	}

	// 시험 값 표

	@Test
	void 시험_값_표의_본문_해시와_서명이_같다() throws Exception {
		assertEquals(253, AdrTestVector.BODY.length);
		assertEquals(AdrTestVector.REQUEST_HASH, HexFormat.of().formatHex(
				java.security.MessageDigest.getInstance("SHA-256").digest(AdrTestVector.BODY)));

		String signing = GatewayRequestVerifier.signingString("POST", "/v1/transfers", AdrTestVector.headers());
		assertEquals("PQC-GW-HMAC-SHA256\nPOST\n/v1/transfers\n1001\nHYBRID\n" + AdrTestVector.REQUEST_HASH
				+ "\n1795413012", signing);
		byte[] key = GatewayHmacKeys.parse(AdrTestVector.KEYS).find("gw-test").orElseThrow();
		assertEquals("7fc305dcc9a10def4ce3231431a1c0ae56ee7ca11b291e80f84b966a3c9cff06",
				HexFormat.of().formatHex(GatewayRequestVerifier.hmacSha256(key, signing)));
	}

	@Test
	void 시험_값_표의_요청은_통과한다() {
		GatewayRequestVerifier verifier = AdrTestVector.verifier(0);
		Verified verified = verifier.verifyHeaders("POST", "/v1/transfers", AdrTestVector.headers());
		assertEquals("gw-test", verified.kid());
		verifier.verifyBody(verified, AdrTestVector.BODY);
	}

	// 1. 헤더 형식

	@Test
	void 헤더가_하나라도_없으면_1단계에서_막는다() {
		String ts = Long.toString(AdrTestVector.TIMESTAMP);
		assertEquals(Reason.HEADERS, failure(with(null, "HYBRID", AdrTestVector.REQUEST_HASH, ts, AdrTestVector.SIGNATURE)));
		assertEquals(Reason.HEADERS, failure(with("1001", null, AdrTestVector.REQUEST_HASH, ts, AdrTestVector.SIGNATURE)));
		assertEquals(Reason.HEADERS, failure(with("1001", "HYBRID", null, ts, AdrTestVector.SIGNATURE)));
		assertEquals(Reason.HEADERS, failure(with("1001", "HYBRID", AdrTestVector.REQUEST_HASH, null, AdrTestVector.SIGNATURE)));
		assertEquals(Reason.HEADERS, failure(with("1001", "HYBRID", AdrTestVector.REQUEST_HASH, ts, null)));
	}

	@ParameterizedTest
	@ValueSource(strings = { "0", "01001", "-1", "+1001", " 1001", "1001 ", "1e3", "12345678901234567", "1001\n" })
	void 기업_ID_형식이_틀리면_막는다(String corporationId) {
		assertEquals(Reason.HEADERS, failure(with(corporationId, "HYBRID", AdrTestVector.REQUEST_HASH,
				Long.toString(AdrTestVector.TIMESTAMP), AdrTestVector.SIGNATURE)));
	}

	@ParameterizedTest
	@ValueSource(strings = { "hybrid", "HYBRID ", "RSA", "" })
	void 모드_형식이_틀리면_막는다(String mode) {
		assertEquals(Reason.HEADERS, failure(with("1001", mode, AdrTestVector.REQUEST_HASH,
				Long.toString(AdrTestVector.TIMESTAMP), AdrTestVector.SIGNATURE)));
	}

	@Test
	void 해시가_대문자이거나_길이가_틀리면_막는다() {
		String ts = Long.toString(AdrTestVector.TIMESTAMP);
		assertEquals(Reason.HEADERS, failure(with("1001", "HYBRID", AdrTestVector.REQUEST_HASH.toUpperCase(), ts,
				AdrTestVector.SIGNATURE)));
		assertEquals(Reason.HEADERS, failure(with("1001", "HYBRID", AdrTestVector.REQUEST_HASH.substring(1), ts,
				AdrTestVector.SIGNATURE)));
	}

	@ParameterizedTest
	@ValueSource(strings = { "0", "01795413012", "1795413012.0", "-1795413012", "1795413012000" })
	void 타임스탬프_형식이_틀리면_막는다(String timestamp) {
		assertEquals(Reason.HEADERS, failure(with("1001", "HYBRID", AdrTestVector.REQUEST_HASH, timestamp,
				AdrTestVector.SIGNATURE)));
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"gw-test:7fc305dcc9a10def4ce3231431a1c0ae56ee7ca11b291e80f84b966a3c9cff06", // v1= 없음
			"v2=gw-test:7fc305dcc9a10def4ce3231431a1c0ae56ee7ca11b291e80f84b966a3c9cff06", // 다른 판
			"v1=gw-test:7FC305DCC9A10DEF4CE3231431A1C0AE56EE7CA11B291E80F84B966A3C9CFF06", // 대문자 hex
			"v1=gw-test:7fc305dc", // 짧은 서명
			"v1=:7fc305dcc9a10def4ce3231431a1c0ae56ee7ca11b291e80f84b966a3c9cff06", // 빈 키 ID
			"v1=gw-test:7fc305dcc9a10def4ce3231431a1c0ae56ee7ca11b291e80f84b966a3c9cff06,v1=x:00", // 뒤에 더 붙음
	})
	void 서명_헤더_형식이_틀리면_막는다(String signature) {
		assertEquals(Reason.HEADERS, failure(with("1001", "HYBRID", AdrTestVector.REQUEST_HASH,
				Long.toString(AdrTestVector.TIMESTAMP), signature)));
	}

	@Test
	void 경로나_메서드_형식이_틀리면_막는다() {
		GatewayRequestVerifier verifier = AdrTestVector.verifier(0);
		assertEquals(Reason.HEADERS, failure(verifier, "POST", "/v1/transfers\n1001", AdrTestVector.headers()));
		assertEquals(Reason.HEADERS, failure(verifier, "POST", "/v1/trans fers", AdrTestVector.headers()));
		assertEquals(Reason.HEADERS, failure(verifier, "POST", "v1/transfers", AdrTestVector.headers()));
		assertEquals(Reason.HEADERS, failure(verifier, "post", "/v1/transfers", AdrTestVector.headers()));
		assertEquals(Reason.HEADERS, failure(verifier, "POST\n", "/v1/transfers", AdrTestVector.headers()));
		assertEquals(Reason.HEADERS, failure(verifier, "PÖST", "/v1/transfers", AdrTestVector.headers())); // 비ASCII 글자
		assertEquals(Reason.HEADERS, failure(verifier, "", "/v1/transfers", AdrTestVector.headers()));
		assertEquals(Reason.HEADERS, failure(verifier, null, "/v1/transfers", AdrTestVector.headers()));
	}

	// 2. 키 ID

	@Test
	void 모르는_키_ID는_2단계에서_막는다() {
		GatewayAuthException e = assertThrows(GatewayAuthException.class, () -> AdrTestVector.verifier(0).verifyHeaders(
				"POST", "/v1/transfers", with("1001", "HYBRID", AdrTestVector.REQUEST_HASH,
						Long.toString(AdrTestVector.TIMESTAMP), AdrTestVector.SIGNATURE.replace("gw-test", "gw-other"))));
		assertEquals(Reason.KEY_ID, e.getReason());
		assertEquals("gw-other", e.getKid());
	}

	@Test
	void 키가_설정되지_않았으면_모두_막는다() {
		GatewayRequestVerifier verifier = new GatewayRequestVerifier(GatewayHmacKeys.parse(""), AdrTestVector.clockAt(0));
		assertEquals(Reason.KEY_ID, failure(verifier, "POST", "/v1/transfers", AdrTestVector.headers()));
	}

	// 3. 시각

	@ParameterizedTest
	@ValueSource(longs = { -60, 60 })
	void 앞뒤_60초까지는_통과한다(long offset) {
		AdrTestVector.verifier(offset).verifyHeaders("POST", "/v1/transfers", AdrTestVector.headers());
	}

	@ParameterizedTest
	@ValueSource(longs = { -61, 61, 3600 })
	void 앞뒤_60초를_넘으면_3단계에서_막는다(long offset) {
		assertEquals(Reason.TIMESTAMP, failure(AdrTestVector.verifier(offset), "POST", "/v1/transfers",
				AdrTestVector.headers()));
	}

	// 4. 서명: 서명 대상 일곱 줄 중 어느 하나라도 바뀌면 틀린다

	@Test
	void 서명_대상_값이_하나라도_다르면_4단계에서_막는다() {
		String ts = Long.toString(AdrTestVector.TIMESTAMP);
		String sig = AdrTestVector.SIGNATURE;
		String hash = AdrTestVector.REQUEST_HASH;
		GatewayRequestVerifier verifier = AdrTestVector.verifier(0);
		assertEquals(Reason.SIGNATURE, failure(verifier, "PUT", "/v1/transfers", AdrTestVector.headers()));
		assertEquals(Reason.SIGNATURE, failure(verifier, "POST", "/v1/transfers/52001/status", AdrTestVector.headers()));
		assertEquals(Reason.SIGNATURE, failure(with("1002", "HYBRID", hash, ts, sig)));
		assertEquals(Reason.SIGNATURE, failure(with("1001", "LEGACY", hash, ts, sig)));
		assertEquals(Reason.SIGNATURE, failure(with("1001", "HYBRID", "0".repeat(64), ts, sig)));
		assertEquals(Reason.SIGNATURE, failure(with("1001", "HYBRID", hash, Long.toString(AdrTestVector.TIMESTAMP + 1), sig)));
		assertEquals(Reason.SIGNATURE, failure(with("1001", "HYBRID", hash, ts, sig.substring(0, sig.length() - 1) + "7")));
	}

	@Test
	void 다른_키로_만든_서명은_4단계에서_막는다() {
		GatewayRequestVerifier verifier = new GatewayRequestVerifier(
				GatewayHmacKeys.parse("gw-test:" + GatewayHmacKeysTest.KEY_B), AdrTestVector.clockAt(0));
		assertEquals(Reason.SIGNATURE, failure(verifier, "POST", "/v1/transfers", AdrTestVector.headers()));
	}

	// 5. 본문

	@Test
	void 본문이_1바이트라도_다르면_5단계에서_막는다() {
		GatewayRequestVerifier verifier = AdrTestVector.verifier(0);
		Verified verified = verifier.verifyHeaders("POST", "/v1/transfers", AdrTestVector.headers());

		byte[] changed = AdrTestVector.BODY_JSON.replace("1500000", "9500000").getBytes(StandardCharsets.UTF_8);
		byte[] extra = Arrays.copyOf(AdrTestVector.BODY, AdrTestVector.BODY.length + 1); // 뒤에 0x00 한 바이트
		for (byte[] body : new byte[][] { changed, extra, new byte[0] }) {
			GatewayAuthException e = assertThrows(GatewayAuthException.class, () -> verifier.verifyBody(verified, body));
			assertEquals(Reason.BODY_HASH, e.getReason());
		}
	}

	@Test
	void 형식_단계의_실패에는_키_ID를_담지_않는다() {
		GatewayAuthException e = assertThrows(GatewayAuthException.class, () -> AdrTestVector.verifier(0)
				.verifyHeaders("POST", "/v1/transfers", with("1001", "HYBRID", AdrTestVector.REQUEST_HASH, "x", "y")));
		assertNull(e.getKid());
	}
}
