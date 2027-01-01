package pqc.transfer.gateway;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import jakarta.servlet.ServletInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 필터의 경로 예외, 본문 캐시, 본문 한도, 401 응답. 서버·DB 없이 돈다. */
class GatewayAuthFilterTest {

	final GatewayAuthFilter filter = new GatewayAuthFilter(AdrTestVector.verifier(0));

	MockHttpServletRequest signedRequest() {
		return sign(new MockHttpServletRequest("POST", AdrTestVector.PATH));
	}

	static MockHttpServletRequest sign(MockHttpServletRequest request) {
		request.setContent(AdrTestVector.BODY);
		request.setContentType("application/json");
		request.addHeader(GatewayRequestVerifier.CORPORATION_ID, AdrTestVector.CORPORATION_ID);
		request.addHeader(GatewayRequestVerifier.CRYPTO_MODE, AdrTestVector.MODE);
		request.addHeader(GatewayRequestVerifier.REQUEST_HASH, AdrTestVector.REQUEST_HASH);
		request.addHeader(GatewayRequestVerifier.TIMESTAMP, Long.toString(AdrTestVector.TIMESTAMP));
		request.addHeader(GatewayRequestVerifier.SIGNATURE, AdrTestVector.SIGNATURE);
		return request;
	}

	/** 필터를 돌리고, 다음 단계로 넘어갔으면 chain.getRequest()가 null이 아니다. */
	MockFilterChain run(MockHttpServletRequest request, MockHttpServletResponse response) throws Exception {
		MockFilterChain chain = new MockFilterChain();
		filter.doFilter(request, response, chain);
		return chain;
	}

	void expectRejected(MockHttpServletRequest request) throws Exception {
		MockHttpServletResponse response = new MockHttpServletResponse();
		MockFilterChain chain = run(request, response);
		assertNull(chain.getRequest(), "다음 단계로 넘어가면 안 된다");
		assertEquals(401, response.getStatus());
		assertEquals("application/json", response.getContentType());
		// openapi.yaml Unauthorized 예시와 같은 값. 원인(어느 단계인지)은 응답에 넣지 않는다
		JsonNode body = JsonMapper.builder().build().readTree(response.getContentAsByteArray());
		assertEquals(Set.of("result_code", "message"), Set.copyOf(body.propertyNames()));
		assertEquals("E1001", body.get("result_code").asString());
		assertEquals("요청을 확인할 수 없습니다", body.get("message").asString());
		assertEquals(response.getContentAsByteArray().length, response.getContentLength());
	}

	@Test
	void 서명이_맞으면_넘기고_컨트롤러는_같은_본문을_여러_번_읽을_수_있다() throws Exception {
		MockFilterChain chain = run(signedRequest(), new MockHttpServletResponse());
		assertNotNull(chain.getRequest());
		var passed = (jakarta.servlet.http.HttpServletRequest) chain.getRequest();
		assertArrayEquals(AdrTestVector.BODY, passed.getInputStream().readAllBytes());
		assertArrayEquals(AdrTestVector.BODY, passed.getInputStream().readAllBytes());
		assertEquals(AdrTestVector.BODY_JSON, passed.getReader().readLine());
		assertEquals(AdrTestVector.BODY.length, passed.getContentLength());
	}

	@Test
	void 통과한_요청에만_확인한_신원을_넘긴다() throws Exception {
		MockHttpServletRequest passed = signedRequest();
		run(passed, new MockHttpServletResponse());
		assertEquals(new GatewayCaller(1001, AdrTestVector.MODE, AdrTestVector.REQUEST_HASH), GatewayCaller.of(passed));

		// 헤더 서명은 맞지만 본문이 다르면(5단계) 신원도 남기지 않는다
		MockHttpServletRequest tampered = signedRequest();
		tampered.setContent(AdrTestVector.BODY_JSON.replace("1500000", "9500000").getBytes(StandardCharsets.UTF_8));
		expectRejected(tampered);
		assertNull(tampered.getAttribute(GatewayCaller.ATTRIBUTE));
	}

	@Test
	void 확인을_건너뛰는_경로에서는_X_Pqc_헤더가_있어도_신원이_없다() throws Exception {
		MockHttpServletRequest request = sign(new MockHttpServletRequest("POST", "/v1/transfers/52001/approvals"));
		assertNotNull(run(request, new MockHttpServletResponse()).getRequest());
		assertNull(request.getAttribute(GatewayCaller.ATTRIBUTE));
	}

	@Test
	void 헤더가_없으면_401() throws Exception {
		expectRejected(new MockHttpServletRequest("POST", AdrTestVector.PATH));
	}

	@Test
	void 같은_헤더가_두_번_오면_401() throws Exception {
		MockHttpServletRequest request = signedRequest();
		request.addHeader(GatewayRequestVerifier.CORPORATION_ID, "1002");
		expectRejected(request);
	}

	@Test
	void 본문이_바뀌면_401() throws Exception {
		MockHttpServletRequest request = signedRequest();
		request.setContent(AdrTestVector.BODY_JSON.replace("1500000", "9500000").getBytes(StandardCharsets.UTF_8));
		expectRejected(request);
	}

	@Test
	void 쿼리_문자열이_있으면_서명이_맞아도_401() throws Exception {
		MockHttpServletRequest request = signedRequest();
		request.setQueryString("debug=1");
		expectRejected(request);
	}

	@Test
	void Content_Length가_한도를_넘으면_읽지_않고_401() throws Exception {
		// 본문을 읽으면 시험이 실패한다. 읽는 도중의 한도가 아니라 Content-Length 확인에서 막혀야 통과한다
		MockHttpServletRequest request = new MockHttpServletRequest("POST", AdrTestVector.PATH) {
			@Override
			public long getContentLengthLong() {
				return GatewayAuthFilter.MAX_BODY_BYTES + 1;
			}

			@Override
			public int getContentLength() {
				return GatewayAuthFilter.MAX_BODY_BYTES + 1;
			}

			@Override
			public ServletInputStream getInputStream() {
				throw new AssertionError("Content-Length가 한도를 넘으면 본문을 읽으면 안 된다");
			}
		};
		expectRejected(sign(request));
	}

	@Test
	void 길이를_알리지_않은_본문도_읽는_도중에_한도를_넘으면_401() throws Exception {
		// chunked 전송처럼 Content-Length가 없는 경우
		MockHttpServletRequest request = new MockHttpServletRequest("POST", AdrTestVector.PATH) {
			@Override
			public long getContentLengthLong() {
				return -1;
			}

			@Override
			public int getContentLength() {
				return -1;
			}
		};
		sign(request).setContent(Arrays.copyOf(AdrTestVector.BODY, GatewayAuthFilter.MAX_BODY_BYTES + 1));
		expectRejected(request);
	}

	// 예외 경로: 원본 URI가 정확히 같을 때만

	@ParameterizedTest
	@ValueSource(strings = { "/v1/transfers/52001/approvals", "/v1/transfers/1/approvals", "/actuator/health" })
	void 결재와_상태_확인은_HMAC_없이_넘긴다(String uri) throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest("POST", uri);
		request.setContent("{\"decision\":\"APPROVED\"}".getBytes(StandardCharsets.UTF_8));
		MockFilterChain chain = run(request, new MockHttpServletResponse());
		assertNotNull(chain.getRequest());
		// 예외 경로의 본문은 필터가 읽지 않는다
		assertFalse(chain.getRequest() instanceof CachedBodyRequest);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"/v1/transfers/0/approvals", // 0으로 시작
			"/v1/transfers/052001/approvals",
			"/v1/transfers/52001/approvals/", // 끝에 /
			"/v1/transfers/52001/approvals;x=y", // 경로 매개변수
			"/v1/transfers/52001;x=y/approvals",
			"//v1/transfers/52001/approvals",
			"/v1/transfers/52001/./approvals",
			"/v1/transfers/52001/APPROVALS",
			"/v1/transfers/%35%32/approvals", // 인코딩된 숫자
			"/v1/transfers/12345678901234567890/approvals", // 20자리
			"/v1/transfers/52001/status",
			"/v1/transfers",
			"/actuator/health/liveness",
			"/actuator/env",
			"/actuator/health;x=y",
			"/error",
			"/",
	})
	void 그_밖의_경로는_HMAC이_필요하다(String uri) throws Exception {
		expectRejected(new MockHttpServletRequest("POST", uri));
	}

	@Test
	void 예외_경로라도_쿼리_문자열이_있으면_401() throws Exception {
		MockHttpServletRequest approvals = new MockHttpServletRequest("POST", "/v1/transfers/52001/approvals");
		approvals.setQueryString("x=1");
		expectRejected(approvals);
		MockHttpServletRequest health = new MockHttpServletRequest("GET", "/actuator/health");
		health.setQueryString("");
		expectRejected(health);
	}
}
