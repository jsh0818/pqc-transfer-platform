package pqc.transfer.gateway;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** 게이트웨이처럼 서명한 이체 요청을 만든다(ADR-0004). 키는 시험 전용이다. */
public final class GatewaySigner {

	public static final String KEYS = AdrTestVector.KEYS;

	private static final byte[] KEY = Base64.getDecoder().decode(KEYS.substring(KEYS.indexOf(':') + 1));

	private GatewaySigner() {
	}

	public static MockHttpServletRequestBuilder transfer(long corporationId, String body) throws Exception {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
		String timestamp = Long.toString(Instant.now().getEpochSecond());
		var headers = new GatewayRequestVerifier.Headers(Long.toString(corporationId), "HYBRID", hash, timestamp, null);
		String mac = HexFormat.of().formatHex(GatewayRequestVerifier.hmacSha256(KEY,
				GatewayRequestVerifier.signingString("POST", "/v1/transfers", headers)));
		return post("/v1/transfers").contentType(MediaType.APPLICATION_JSON).content(bytes)
				.header(GatewayRequestVerifier.CORPORATION_ID, corporationId)
				.header(GatewayRequestVerifier.CRYPTO_MODE, "HYBRID")
				.header(GatewayRequestVerifier.REQUEST_HASH, hash)
				.header(GatewayRequestVerifier.TIMESTAMP, timestamp)
				.header(GatewayRequestVerifier.SIGNATURE, "v1=gw-test:" + mac);
	}
}
