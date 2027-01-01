package pqc.transfer.approval;

/** docs/api/message-spec.md 4장의 결과 코드 중 이체 API가 쓰는 것. */
public enum ErrorCode {
	INVALID_REQUEST("E1000", 400, "요청 형식이 올바르지 않습니다"),
	/** 게이트웨이 HMAC 확인 실패(ADR-0004). 메시지는 원인을 알려 주지 않는다(openapi.yaml Unauthorized). */
	UNVERIFIED_REQUEST("E1001", 401, "요청을 확인할 수 없습니다"),
	INSUFFICIENT_BALANCE("E2002", 422, "잔액이 부족합니다"),
	/** 계좌 없음, 다른 기업 계좌, 동결, 기업의 접수 정지를 구별하지 않는다. 구별하면 남의 계좌가 있는지 알 수 있다. */
	ACCOUNT_UNAVAILABLE("E2005", 422, "출금 계좌를 사용할 수 없습니다"),
	SAME_USER("E2006", 403, "작성자와 승인자가 같습니다"),
	ALREADY_PROCESSED("E2007", 409, "이미 처리된 이체입니다"),
	NOT_FOUND("E2008", 404, "이체를 찾을 수 없습니다"),
	DUPLICATE_APPROVER("E2009", 409, "이미 결재한 이체입니다"),
	NOT_AUTHORIZED("E2010", 403, "결재 권한이 없습니다"),
	/** 같은 멱등성 키인데 request_hash가 다르다(ADR-0005). 기존 이체의 정보는 싣지 않는다. */
	KEY_REUSED("E2011", 409, "같은 idempotency_key로 다른 내용의 이체가 이미 접수되었습니다"),
	/** 우리 은행으로 보내는데 입금 계좌가 없거나 동결이다. 둘을 구별하지 않는다(ADR-0006, 위협 모델 T14). */
	PAYEE_UNAVAILABLE("E2012", 422, "입금 계좌를 사용할 수 없습니다");

	private final String code;
	private final int httpStatus;
	private final String message;

	ErrorCode(String code, int httpStatus, String message) {
		this.code = code;
		this.httpStatus = httpStatus;
		this.message = message;
	}

	public String code() {
		return code;
	}

	public int httpStatus() {
		return httpStatus;
	}

	public String message() {
		return message;
	}
}
