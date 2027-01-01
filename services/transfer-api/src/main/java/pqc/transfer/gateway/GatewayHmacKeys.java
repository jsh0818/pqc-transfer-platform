package pqc.transfer.gateway;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 게이트웨이와 나눠 가진 HMAC 키 목록(ADR-0004). 설정 값은 "키ID:base64,키ID:base64" 형식이다.
 * 키를 바꾸는 동안에는 옛 키와 새 키 두 개를 둔다.
 *
 * 형식이 틀리면 앱이 시작하지 않는다. 오류 메시지에 키 값은 넣지 않는다(T9).
 */
public final class GatewayHmacKeys {

	/** 32바이트(256비트) 미만은 받지 않는다. */
	static final int MIN_KEY_BYTES = 32;

	static final Pattern KID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

	private final Map<String, byte[]> keys;

	private GatewayHmacKeys(Map<String, byte[]> keys) {
		this.keys = keys;
	}

	/** @param config 비어 있으면 키가 없는 목록(모든 게이트웨이 요청이 401) */
	public static GatewayHmacKeys parse(String config) {
		Map<String, byte[]> keys = new LinkedHashMap<>();
		if (config == null || config.isBlank()) {
			return new GatewayHmacKeys(Map.of());
		}
		for (String entry : config.split(",", -1)) {
			String item = entry.strip();
			int colon = item.indexOf(':');
			if (colon < 0) {
				throw invalid("항목이 '키ID:base64' 형식이 아님");
			}
			String kid = item.substring(0, colon);
			if (!KID.matcher(kid).matches()) {
				throw invalid("키 ID 형식 오류(영문, 숫자, . _ - 1~64자)");
			}
			byte[] key;
			try {
				key = Base64.getDecoder().decode(item.substring(colon + 1));
			}
			catch (IllegalArgumentException e) {
				throw invalid("키 " + kid + "의 값이 base64가 아님");
			}
			if (key.length < MIN_KEY_BYTES) {
				throw invalid("키 " + kid + "가 " + MIN_KEY_BYTES + "바이트보다 짧음");
			}
			if (keys.putIfAbsent(kid, key) != null) {
				throw invalid("키 ID 중복: " + kid);
			}
		}
		return new GatewayHmacKeys(Map.copyOf(keys));
	}

	Optional<byte[]> find(String kid) {
		return Optional.ofNullable(keys.get(kid));
	}

	public boolean isEmpty() {
		return keys.isEmpty();
	}

	public Set<String> kids() {
		return keys.keySet();
	}

	private static IllegalArgumentException invalid(String reason) {
		return new IllegalArgumentException("PQC_GATEWAY_HMAC_KEYS 설정 오류: " + reason);
	}
}
