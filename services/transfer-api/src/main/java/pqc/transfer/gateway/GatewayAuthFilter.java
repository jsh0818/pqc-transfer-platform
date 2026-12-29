package pqc.transfer.gateway;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Enumeration;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.gateway.GatewayAuthException.Reason;
import pqc.transfer.gateway.GatewayRequestVerifier.Headers;
import pqc.transfer.gateway.GatewayRequestVerifier.Verified;
import pqc.transfer.web.ErrorBody;
import tools.jackson.databind.json.JsonMapper;

/**
 * 게이트웨이(F2)에서 온 요청인지 HMAC으로 확인한다(ADR-0004, 위협 T15).
 *
 * 모든 경로에 적용하고, 예외는 아래 두 가지가 원본 URI와 정확히 같을 때뿐이다(목록에 없는 경로는 막는 쪽으로 둔다).
 * Spring은 ";x=y"나 "//"가 섞인 경로도 컨트롤러로 보낼 수 있어서, 접두사로 고르면 확인을 건너뛰는 길이 생긴다.
 * <ul>
 * <li>결재 {@code /v1/transfers/{id}/approvals}: 어드민 통로(F7). W7부터 JWT로 인증한다</li>
 * <li>{@code /actuator/health}: 상태 확인</li>
 * </ul>
 * 쿼리 문자열이 있으면 어느 경로든 거부한다(서명 대상 경로에는 쿼리가 없다).
 *
 * 실패하면 401과 고정 본문({@link ErrorCode#UNVERIFIED_REQUEST}, E1001)으로 답하고, 단계와 키 ID만 로그에 남긴다. 게이트웨이는 401을 E9000으로 바꿔 기업에 답한다.
 */
public class GatewayAuthFilter extends OncePerRequestFilter {

	/** 이체 본문(JCS)은 수백 바이트다. 이보다 크면 읽는 도중에 멈춘다. */
	static final int MAX_BODY_BYTES = 16 * 1024;

	private static final Pattern APPROVALS = Pattern.compile("/v1/transfers/[1-9][0-9]{0,18}/approvals");
	private static final String HEALTH = "/actuator/health";

	private static final ErrorCode REJECTED = ErrorCode.UNVERIFIED_REQUEST;
	private static final byte[] UNAUTHORIZED = JsonMapper.builder().build()
			.writeValueAsBytes(new ErrorBody(REJECTED.code(), REJECTED.message()));

	private static final Logger log = LoggerFactory.getLogger(GatewayAuthFilter.class);

	private final GatewayRequestVerifier verifier;

	public GatewayAuthFilter(GatewayRequestVerifier verifier) {
		this.verifier = verifier;
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
			throws ServletException, IOException {
		String uri = request.getRequestURI(); // 디코딩·정규화 전의 원본
		byte[] body;
		try {
			if (request.getQueryString() != null) {
				throw new GatewayAuthException(Reason.QUERY_STRING, null);
			}
			if (HEALTH.equals(uri) || APPROVALS.matcher(uri).matches()) {
				chain.doFilter(request, response);
				return;
			}
			Headers headers = headers(request);
			Verified verified = verifier.verifyHeaders(request.getMethod(), uri, headers);
			body = readBody(request, verified.kid());
			verifier.verifyBody(verified, body);
			// 1~5단계를 모두 통과한 값만 컨트롤러에 넘긴다
			request.setAttribute(GatewayCaller.ATTRIBUTE, new GatewayCaller(Long.parseLong(headers.corporationId()),
					headers.cryptoMode(), headers.requestHash()));
		}
		catch (GatewayAuthException e) {
			reject(response, e);
			return;
		}
		chain.doFilter(new CachedBodyRequest(request, body), response);
	}

	private static Headers headers(HttpServletRequest request) {
		return new Headers(single(request, GatewayRequestVerifier.CORPORATION_ID),
				single(request, GatewayRequestVerifier.CRYPTO_MODE), single(request, GatewayRequestVerifier.REQUEST_HASH),
				single(request, GatewayRequestVerifier.TIMESTAMP), single(request, GatewayRequestVerifier.SIGNATURE));
	}

	/** 같은 이름의 헤더가 두 번 오면 어느 값을 서명했는지 모호하므로 없는 것으로 본다(→ 1단계 실패). */
	private static String single(HttpServletRequest request, String name) {
		Enumeration<String> values = request.getHeaders(name);
		if (values == null || !values.hasMoreElements()) {
			return null;
		}
		String value = values.nextElement();
		return values.hasMoreElements() ? null : value;
	}

	/** Content-Length를 믿지 않고, 읽는 도중에 한도를 넘으면 멈춘다(chunked 전송 포함). */
	private static byte[] readBody(HttpServletRequest request, String kid) throws IOException {
		if (request.getContentLengthLong() > MAX_BODY_BYTES) {
			throw new GatewayAuthException(Reason.BODY_TOO_LARGE, kid);
		}
		byte[] body = request.getInputStream().readNBytes(MAX_BODY_BYTES + 1);
		if (body.length > MAX_BODY_BYTES) {
			throw new GatewayAuthException(Reason.BODY_TOO_LARGE, kid);
		}
		return body;
	}

	private static void reject(HttpServletResponse response, GatewayAuthException e) throws IOException {
		// 키 ID는 형식 확인을 통과한 값만 남는다. 키, 서명 값, 본문, 경로는 남기지 않는다
		log.warn("게이트웨이 요청 거부: 단계 {}, 키 ID {}", e.getReason(), e.getKid() == null ? "-" : e.getKid());
		response.setStatus(REJECTED.httpStatus());
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setContentLength(UNAUTHORIZED.length);
		response.getOutputStream().write(UNAUTHORIZED);
	}
}
