package pqc.transfer.web;

import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/**
 * POST /v1/transfers 본문. 게이트웨이가 넘기는 transfer 객체(openapi.yaml TransferRequest)이고 security는 없다.
 *
 * 게이트웨이가 이미 같은 제약을 확인하지만 여기서도 확인한다. 두 서비스의 규칙이 어긋나면 DB 오류(E9000)가 아니라 E1000으로 드러난다.
 * memo와 requested_at은 형식만 본다. DB에 두지 않고, 값은 request_hash에 들어 있다.
 */
record TransferRequestBody(String idempotencyKey, long corporationId, String fromAccountNo, String toBankCode,
		String toAccountNo, long amount) {

	private static final Set<String> FIELDS = Set.of("idempotency_key", "corporation_id", "from_account_no",
			"to_bank_code", "to_account_no", "amount", "currency", "memo", "requested_at");

	private static final Pattern ACCOUNT_NO = Pattern.compile("[0-9]{10,16}");
	private static final Pattern BANK_CODE = Pattern.compile("[0-9]{3}");
	private static final Pattern AMOUNT = Pattern.compile("[1-9][0-9]{0,14}"); // 최대 15자리라 long을 넘지 않는다

	static TransferRequestBody parse(byte[] body) {
		JsonNode node = StrictJson.object(body, FIELDS);
		String idempotencyKey = StrictJson.text(node, "idempotency_key", 8, 64);
		long corporationId = corporationId(node.get("corporation_id"));
		String fromAccountNo = match(node, "from_account_no", ACCOUNT_NO);
		String toBankCode = match(node, "to_bank_code", BANK_CODE);
		String toAccountNo = match(node, "to_account_no", ACCOUNT_NO);
		long amount = Long.parseLong(match(node, "amount", AMOUNT));
		if (!"KRW".equals(StrictJson.text(node, "currency", 3, 3))) {
			throw new InvalidRequestException("currency: KRW가 아님");
		}
		if (node.has("memo")) {
			StrictJson.text(node, "memo", 0, 20);
		}
		requireDateTime(node, "requested_at");
		return new TransferRequestBody(idempotencyKey, corporationId, fromAccountNo, toBankCode, toAccountNo, amount);
	}

	private static long corporationId(JsonNode node) {
		if (node == null || !node.isIntegralNumber() || !node.canConvertToLong() || node.asLong() < 1) {
			throw new InvalidRequestException("corporation_id: 1 이상의 정수가 아님");
		}
		return node.asLong();
	}

	private static String match(JsonNode node, String field, Pattern pattern) {
		String value = StrictJson.text(node, field, 1, 64);
		if (!pattern.matcher(value).matches()) {
			throw new InvalidRequestException(field + ": 형식");
		}
		return value;
	}

	private static void requireDateTime(JsonNode node, String field) {
		try {
			OffsetDateTime.parse(StrictJson.text(node, field, 1, 40));
		}
		catch (DateTimeParseException e) {
			throw new InvalidRequestException(field + ": ISO 8601 시각이 아님");
		}
	}

	/** 로그에 계좌·금액이 찍히지 않게 한다. */
	@Override
	public String toString() {
		return "TransferRequestBody[corporationId=" + corporationId + "]";
	}
}
