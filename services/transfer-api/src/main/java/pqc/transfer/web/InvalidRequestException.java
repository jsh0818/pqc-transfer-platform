package pqc.transfer.web;

/** 요청 본문이 계약과 다르다(E1000). 어느 항목인지(reason)는 로그에만 남기고 값은 담지 않는다. */
class InvalidRequestException extends RuntimeException {

	InvalidRequestException(String reason) {
		super(reason, null, false, false); // 정상적인 거부라 스택 추적이 필요 없다
	}
}
