package pqc.transfer.web;

import java.util.Set;
import pqc.transfer.approval.ApprovalException;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.domain.Decision;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * POST /v1/transfers/{transferId}/approvals 요청 본문(openapi.yaml ApprovalRequest).
 *
 * 본문을 JSON 트리로 읽어 직접 확인한다. 객체로 바로 바꾸면 설정에 따라 숫자가 enum 순번으로 바뀌거나("decision": 1 → REJECTED)
 * 모르는 항목이 무시되거나, 같은 키가 두 번 오면 마지막 값이 쓰인다. 결재처럼 돈이 걸린 입력은 계약과 정확히 같아야 받는다.
 * 같은 키가 두 번이면 로그·프록시가 보는 값과 서버가 처리하는 값이 달라질 수 있어 거부한다(게이트웨이 RequestVerifier와 같은 방식).
 */
public record ApprovalRequestBody(Decision decision, String reason) {

	/** openapi.yaml ApprovalRequest.reason maxLength, DB approval.reason varchar(200)과 같다(둘 다 문자 수 기준). */
	static final int REASON_MAX = 200;

	private static final Set<String> FIELDS = Set.of("decision", "reason");

	private static final JsonMapper JSON = JsonMapper.builder()
			.enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION) // 같은 키가 두 번이면 오류
			.enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS) // 본문 뒤에 다른 JSON을 붙이면 오류
			.build();

	/** @param body 요청 본문 바이트(UTF-8). null이거나 비어 있으면 E1000 */
	static ApprovalRequestBody parse(byte[] body) {
		if (body == null || body.length == 0) {
			throw invalid();
		}
		JsonNode node;
		try {
			node = JSON.readTree(body);
		}
		catch (JacksonException e) {
			throw invalid(); // 깨진 JSON, 중복 키, 뒤에 붙은 내용
		}
		if (node == null || !node.isObject()) {
			throw invalid();
		}
		for (String name : node.propertyNames()) {
			if (!FIELDS.contains(name)) {
				throw invalid(); // 정의되지 않은 항목
			}
		}
		JsonNode value = node.get("decision");
		Decision decision;
		if (value != null && value.isString() && "APPROVED".equals(value.asString())) {
			decision = Decision.APPROVED;
		}
		else if (value != null && value.isString() && "REJECTED".equals(value.asString())) {
			decision = Decision.REJECTED;
		}
		else {
			throw invalid(); // 없음, null, 숫자, 소문자, 그 밖의 값
		}
		JsonNode reasonNode = node.get("reason");
		String reason = null;
		if (reasonNode != null && !reasonNode.isNull()) {
			if (!reasonNode.isString()) {
				throw invalid();
			}
			reason = reasonNode.asString();
		}
		checkReason(reason);
		return new ApprovalRequestBody(decision, reason);
	}

	/**
	 * 게이트웨이(#24)의 문자열 공통 제약과 같다. 제어 문자(U+0000~U+001F, U+007F~U+009F)와 짝 없는 서로게이트는 받지 않는다.
	 * NUL은 PostgreSQL에 저장할 수 없고, 줄바꿈은 로그와 어드민 화면을 어지럽힌다.
	 * 길이는 DB(varchar)처럼 문자(코드 포인트) 수로 센다.
	 */
	static void checkReason(String reason) {
		if (reason == null) {
			return;
		}
		if (reason.codePointCount(0, reason.length()) > REASON_MAX) {
			throw invalid();
		}
		for (int i = 0; i < reason.length(); i++) {
			char c = reason.charAt(i);
			if (Character.isISOControl(c) || Character.isLowSurrogate(c)) {
				throw invalid();
			}
			if (Character.isHighSurrogate(c)) {
				if (i + 1 < reason.length() && Character.isLowSurrogate(reason.charAt(i + 1))) {
					i++; // 짝이 맞는 서로게이트(이모지 등)
					continue;
				}
				throw invalid();
			}
		}
	}

	private static ApprovalException invalid() {
		return new ApprovalException(ErrorCode.INVALID_REQUEST);
	}
}
