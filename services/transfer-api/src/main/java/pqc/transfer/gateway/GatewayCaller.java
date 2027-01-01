package pqc.transfer.gateway;

import jakarta.servlet.http.HttpServletRequest;

/**
 * HMAC 확인을 통과한 요청의 신원(ADR-0004). {@link GatewayAuthFilter}만 만들어 요청 속성으로 넘긴다.
 * 컨트롤러가 X-Pqc-* 헤더를 직접 읽으면, 필터의 예외 경로가 늘었을 때 확인하지 않은 헤더를 믿게 된다. 속성은 밖에서 넣을 수 없다.
 *
 * @param corporationId 게이트웨이가 기업 서명으로 확인한 기업
 * @param cryptoMode    요청에 쓴 암호 모드(LEGACY, HYBRID, PQC)
 * @param requestHash   본문 바이트의 SHA-256(소문자 hex). 필터가 본문과 같은지 확인했다
 */
public record GatewayCaller(long corporationId, String cryptoMode, String requestHash) {

	public static final String ATTRIBUTE = GatewayCaller.class.getName();

	/** 필터를 거치지 않은 요청이면 실패한다(E9000). 확인 없이 처리하는 것보다 멈추는 쪽이 안전하다. */
	public static GatewayCaller of(HttpServletRequest request) {
		if (request.getAttribute(ATTRIBUTE) instanceof GatewayCaller caller) {
			return caller;
		}
		throw new IllegalStateException("게이트웨이 확인을 거치지 않은 요청");
	}
}
