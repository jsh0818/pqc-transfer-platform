package pqc.transfer.web;

import java.util.Set;
import pqc.transfer.approval.ApprovalException;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.domain.Decision;
import tools.jackson.databind.JsonNode;

/**
 * POST /v1/transfers/{transferId}/approvals 요청 본문(openapi.yaml ApprovalRequest).
 *
 * 본문을 JSON 트리로 읽어 직접 확인한다. 객체로 바로 바꾸면 설정에 따라 숫자가 enum 순번으로 바뀌거나("decision": 1 → REJECTED)
 * 모르는 항목이 무시되거나, 같은 키가 두 번 오면 마지막 값이 쓰인다. 결재처럼 돈이 걸린 입력은 계약과 정확히 같아야 받는다.
 * 공통 규칙(중복 키, 여분 내용, 정의되지 않은 항목, 문자 제약)은 {@link StrictJson}에 있다.
 */
public record ApprovalRequestBody(Decision decision, String reason) {

	/** openapi.yaml ApprovalRequest.reason maxLength, DB approval.reason varchar(200)과 같다(둘 다 문자 수 기준). */
	static final int REASON_MAX = 200;

	private static final Set<String> FIELDS = Set.of("decision", "reason");

	/** @param body 요청 본문 바이트(UTF-8). null이거나 비어 있으면 E1000 */
	static ApprovalRequestBody parse(byte[] body) {
		JsonNode node = StrictJson.object(body, FIELDS);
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
		if (reason != null) {
			StrictJson.checkText(reason, "reason", 0, REASON_MAX);
		}
		return new ApprovalRequestBody(decision, reason);
	}

	private static ApprovalException invalid() {
		return new ApprovalException(ErrorCode.INVALID_REQUEST);
	}
}
