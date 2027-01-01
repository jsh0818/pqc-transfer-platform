package pqc.transfer.accept;

import pqc.transfer.approval.ErrorCode;

/** 이체를 접수할 수 없을 때 던진다. API 계층이 errorCode로 HTTP 상태와 result_code를 만든다. */
public class AcceptException extends RuntimeException {

	private final ErrorCode errorCode;

	public AcceptException(ErrorCode errorCode) {
		super(errorCode.message());
		this.errorCode = errorCode;
	}

	public ErrorCode getErrorCode() {
		return errorCode;
	}
}
