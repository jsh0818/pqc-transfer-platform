package pqc.transfer.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/** PQC_GATEWAY_HMAC_KEYS 설정 읽기. 잘못된 설정은 앱이 시작하지 않게 막는다. */
class GatewayHmacKeysTest {

	static final String KEY_A = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // 32바이트
	static final String KEY_B = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="; // 32바이트(0x20~0x3f)

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = { "  " })
	void 설정이_없으면_키가_없다(String config) {
		assertTrue(GatewayHmacKeys.parse(config).isEmpty());
	}

	@Test
	void 키를_바꾸는_동안_두_개를_둘_수_있다() {
		GatewayHmacKeys keys = GatewayHmacKeys.parse("gw-old:" + KEY_A + ", gw-new:" + KEY_B);
		assertEquals(Set.of("gw-old", "gw-new"), keys.kids());
		assertTrue(keys.find("gw-new").isPresent());
		assertFalse(keys.find("gw-other").isPresent());
	}

	@ParameterizedTest
	@ValueSource(strings = {
			KEY_A, // 키 ID 없음
			":" + KEY_A, // 빈 키 ID
			"gw test:" + KEY_A, // 키 ID에 공백
			"gw-test:not base64!", // base64가 아님
			"gw-test:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==", // 31바이트
			"gw-test:" + KEY_A + ",gw-test:" + KEY_B, // 키 ID 중복
			"gw-test:" + KEY_A + ",", // 빈 항목
	})
	void 잘못된_설정은_거부하고_메시지에_키_값을_넣지_않는다(String config) {
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> GatewayHmacKeys.parse(config));
		// 각 항목의 ':' 뒤(':'가 없으면 항목 전체)가 키 자리다. 형식이 틀린 값(base64 아님, 짧은 키)도 메시지에 나오면 안 된다
		for (String entry : config.split(",", -1)) {
			String value = entry.substring(entry.indexOf(':') + 1).strip();
			if (!value.isEmpty()) {
				assertFalse(e.getMessage().contains(value), e.getMessage());
			}
		}
	}
}
