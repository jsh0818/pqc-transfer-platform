package pqc.transfer.web;

import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 요청 본문을 엄격하게 읽는다. 같은 키 두 번, 본문 뒤 여분 내용, 정의되지 않은 항목, 쓸 수 없는 문자를 거부한다(E1000).
 * 같은 키가 두 번이면 로그·프록시가 보는 값과 서버가 처리하는 값이 달라질 수 있다(게이트웨이 RequestVerifier와 같은 방식).
 */
final class StrictJson {

	private static final JsonMapper JSON = JsonMapper.builder()
			.enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION) // 같은 키가 두 번이면 오류
			.enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS) // 본문 뒤에 다른 JSON을 붙이면 오류
			.build();

	private StrictJson() {
	}

	/**
	 * @param body   요청 본문 바이트(UTF-8). null이거나 비어 있으면 E1000
	 * @param fields 허용하는 항목 이름
	 */
	static JsonNode object(byte[] body, Set<String> fields) {
		if (body == null || body.length == 0) {
			throw new InvalidRequestException("본문 없음");
		}
		JsonNode node;
		try {
			node = JSON.readTree(body);
		}
		catch (JacksonException e) {
			// Jackson 메시지에는 본문 일부가 들어 있어 붙이지 않는다
			throw new InvalidRequestException("JSON 형식 오류(깨진 JSON, 중복 키, 뒤에 붙은 내용)");
		}
		if (node == null || !node.isObject()) {
			throw new InvalidRequestException("본문이 객체가 아님");
		}
		for (String name : node.propertyNames()) {
			if (!fields.contains(name)) {
				throw new InvalidRequestException("정의되지 않은 항목"); // 이름도 요청 값이라 남기지 않는다
			}
		}
		return node;
	}

	/** 필수 문자열. 숫자·null은 받지 않는다. */
	static String text(JsonNode parent, String field, int min, int max) {
		JsonNode node = parent.get(field);
		if (node == null || !node.isString()) {
			throw new InvalidRequestException(field + ": 문자열이 아님");
		}
		String value = node.asString();
		checkText(value, field, min, max);
		return value;
	}

	/**
	 * 문자열 공통 제약(message-spec 2-2). 제어 문자(U+0000~U+001F, U+007F~U+009F)와 짝 없는 서로게이트는 받지 않는다.
	 * NUL은 PostgreSQL에 저장할 수 없고, 줄바꿈은 로그와 어드민 화면을 어지럽힌다.
	 * 길이는 DB(varchar)처럼 문자(코드 포인트) 수로 센다.
	 */
	static void checkText(String value, String field, int min, int max) {
		int length = value.codePointCount(0, value.length());
		if (length < min || length > max) {
			throw new InvalidRequestException(field + ": 길이");
		}
		// codePoints()는 짝이 맞는 서로게이트를 한 문자로 합치므로, 서로게이트 범위가 남아 있으면 짝이 없는 것이다
		if (value.codePoints().anyMatch(c -> Character.isISOControl(c)
				|| (c >= Character.MIN_SURROGATE && c <= Character.MAX_SURROGATE))) {
			throw new InvalidRequestException(field + ": 쓸 수 없는 문자");
		}
	}
}
