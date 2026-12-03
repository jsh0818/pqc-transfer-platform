package pqc.transfer.gateway;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import pqc.transfer.gateway.GatewayAuthException.Reason;

/**
 * ADR-0004의 확인 순서 1~5. 서블릿과 떼어 두어 DB·서버 없이 시험 값 표로 확인할 수 있다.
 * 1~4단계(헤더)를 통과해야 본문을 읽는다. 위조된 요청의 본문은 읽지 않는다.
 */
public final class GatewayRequestVerifier {

	public static final String CORPORATION_ID = "X-Pqc-Corporation-Id";
	public static final String CRYPTO_MODE = "X-Pqc-Crypto-Mode";
	public static final String REQUEST_HASH = "X-Pqc-Request-Hash";
	public static final String TIMESTAMP = "X-Pqc-Gateway-Timestamp";
	public static final String SIGNATURE = "X-Pqc-Gateway-Signature";

	static final String FORMAT_NAME = "PQC-GW-HMAC-SHA256";
	static final long MAX_SKEW_SECONDS = 60;

	// 서명 대상 줄에 들어가는 값은 형식을 먼저 확인한다(줄바꿈이 끼어 다른 줄처럼 보이는 것을 막는다)
	private static final Pattern CORPORATION_ID_FORMAT = Pattern.compile("[1-9][0-9]{0,15}"); // 게이트웨이 상한 2^53-1과 같은 자릿수
	private static final Pattern CRYPTO_MODE_FORMAT = Pattern.compile("LEGACY|HYBRID|PQC");
	private static final Pattern HASH_FORMAT = Pattern.compile("[0-9a-f]{64}");
	private static final Pattern TIMESTAMP_FORMAT = Pattern.compile("[1-9][0-9]{0,11}");
	private static final Pattern SIGNATURE_FORMAT = Pattern.compile("v1=([A-Za-z0-9._-]{1,64}):([0-9a-f]{64})");
	/** 경로는 Tomcat이 이미 확인하지만, 서명 대상에 넣기 전에 한 번 더 본다. 쿼리 문자열은 따로 거부한다. */
	private static final Pattern PATH_FORMAT = Pattern.compile("/[\\x21-\\x7e]*");
	private static final Pattern METHOD_FORMAT = Pattern.compile("[A-Z]{1,16}");

	private static final HexFormat HEX = HexFormat.of();

	private final GatewayHmacKeys keys;
	private final Clock clock;

	public GatewayRequestVerifier(GatewayHmacKeys keys, Clock clock) {
		this.keys = keys;
		this.clock = clock;
	}

	/** 게이트웨이 헤더 다섯 개. 헤더가 없거나 같은 이름이 두 번 이상 오면 null로 넘긴다. */
	public record Headers(String corporationId, String cryptoMode, String requestHash, String timestamp,
			String signature) {
	}

	/** 1~4단계를 통과한 요청. 5단계(본문 해시)에 쓴다. */
	public record Verified(String kid, String requestHash) {
	}

	/** 1~4단계: 헤더 형식 → 키 ID → 시각 → 서명. */
	public Verified verifyHeaders(String method, String path, Headers h) {
		// 1. 헤더 다섯 개가 모두 있고 형식이 맞는가
		if (!matches(CORPORATION_ID_FORMAT, h.corporationId()) || !matches(CRYPTO_MODE_FORMAT, h.cryptoMode())
				|| !matches(HASH_FORMAT, h.requestHash()) || !matches(TIMESTAMP_FORMAT, h.timestamp())
				|| !matches(PATH_FORMAT, path) || !matches(METHOD_FORMAT, method)) {
			throw new GatewayAuthException(Reason.HEADERS, null);
		}
		Matcher signature = h.signature() == null ? null : SIGNATURE_FORMAT.matcher(h.signature());
		if (signature == null || !signature.matches()) {
			throw new GatewayAuthException(Reason.HEADERS, null);
		}
		String kid = signature.group(1);

		// 2. 키 ID가 설정된 키 중 하나인가
		byte[] key = keys.find(kid).orElseThrow(() -> new GatewayAuthException(Reason.KEY_ID, kid));

		// 3. 타임스탬프가 지금 시각의 앞뒤 60초 안인가 (12자리 이하라 빼기가 넘치지 않는다)
		long skew = Math.abs(clock.instant().getEpochSecond() - Long.parseLong(h.timestamp()));
		if (skew > MAX_SKEW_SECONDS) {
			throw new GatewayAuthException(Reason.TIMESTAMP, kid);
		}

		// 4. 서명이 맞는가. 상수 시간 비교
		byte[] expected = hmacSha256(key, signingString(method, path, h));
		if (!MessageDigest.isEqual(expected, HEX.parseHex(signature.group(2)))) {
			throw new GatewayAuthException(Reason.SIGNATURE, kid);
		}
		return new Verified(kid, h.requestHash());
	}

	/** 5단계: 받은 본문의 SHA-256이 X-Pqc-Request-Hash와 같은가. */
	public void verifyBody(Verified verified, byte[] body) {
		byte[] actual;
		try {
			actual = MessageDigest.getInstance("SHA-256").digest(body);
		}
		catch (GeneralSecurityException e) {
			throw new IllegalStateException("SHA-256을 쓸 수 없음", e);
		}
		if (!MessageDigest.isEqual(actual, HEX.parseHex(verified.requestHash()))) {
			throw new GatewayAuthException(Reason.BODY_HASH, verified.kid());
		}
	}

	/** ADR-0004 "형식": 일곱 줄을 LF로 잇는다. 마지막 줄 뒤에는 줄바꿈이 없다. */
	static String signingString(String method, String path, Headers h) {
		return String.join("\n", FORMAT_NAME, method, path, h.corporationId(), h.cryptoMode(), h.requestHash(),
				h.timestamp());
	}

	static byte[] hmacSha256(byte[] key, String data) {
		try {
			Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(key, "HmacSHA256"));
			return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
		}
		catch (GeneralSecurityException e) {
			throw new IllegalStateException("HmacSHA256을 쓸 수 없음", e);
		}
	}

	private static boolean matches(Pattern pattern, String value) {
		return value != null && pattern.matcher(value).matches();
	}
}
