package pqc.transfer.gateway;

/** 게이트웨이 요청 확인 실패. 어느 단계에서 막혔는지와 키 ID만 담는다(키·서명 값은 담지 않는다). */
public class GatewayAuthException extends RuntimeException {

	/** 로그에 남기는 실패 단계. 앞의 다섯 개는 ADR-0004 확인 순서 1~5와 같다. */
	public enum Reason {
		HEADERS, KEY_ID, TIMESTAMP, SIGNATURE, BODY_HASH, BODY_TOO_LARGE, QUERY_STRING
	}

	private final Reason reason;
	private final String kid;

	public GatewayAuthException(Reason reason, String kid) {
		super(reason.name(), null, false, false); // 정상적인 거부라 스택 추적이 필요 없다
		this.reason = reason;
		this.kid = kid;
	}

	public Reason getReason() {
		return reason;
	}

	/** 형식이 확인된 키 ID. 헤더 형식 단계에서 막히면 null. */
	public String getKid() {
		return kid;
	}
}
