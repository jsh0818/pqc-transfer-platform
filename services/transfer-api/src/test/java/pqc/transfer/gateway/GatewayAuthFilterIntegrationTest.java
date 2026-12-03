package pqc.transfer.gateway;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * 앱 전체에서 필터가 등록되어 있는지 확인한다(설정 → 키 → 필터 → MVC). 실제 DB가 필요하다(앱이 시작하려면).
 * 이체 접수 컨트롤러는 다음 PR이라, 지금은 "필터를 통과하면 404, 막히면 401"로 구별한다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest(properties = "pqc.gateway.hmac-keys=" + AdrTestVector.KEYS)
@AutoConfigureMockMvc
class GatewayAuthFilterIntegrationTest {

	@TestConfiguration
	static class FixedClock {
		@Bean
		@Primary
		Clock fixedClock() {
			return AdrTestVector.clockAt(5);
		}
	}

	@Autowired
	MockMvc mvc;

	MockHttpServletRequestBuilder signed(byte[] body) {
		return post(AdrTestVector.PATH).contentType(MediaType.APPLICATION_JSON).content(body)
				.header(GatewayRequestVerifier.CORPORATION_ID, AdrTestVector.CORPORATION_ID)
				.header(GatewayRequestVerifier.CRYPTO_MODE, AdrTestVector.MODE)
				.header(GatewayRequestVerifier.REQUEST_HASH, AdrTestVector.REQUEST_HASH)
				.header(GatewayRequestVerifier.TIMESTAMP, Long.toString(AdrTestVector.TIMESTAMP))
				.header(GatewayRequestVerifier.SIGNATURE, AdrTestVector.SIGNATURE);
	}

	@Test
	void 시험_값_표의_요청은_필터를_통과한다() throws Exception {
		mvc.perform(signed(AdrTestVector.BODY)).andExpect(status().isNotFound());
	}

	@Test
	void 본문을_바꾸면_401_E1001() throws Exception {
		mvc.perform(signed(AdrTestVector.BODY_JSON.replace("1500000", "9500000").getBytes(StandardCharsets.UTF_8)))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.result_code").value("E1001"));
	}

	@Test
	void 서명이_없으면_401_E1001() throws Exception {
		mvc.perform(post(AdrTestVector.PATH).contentType(MediaType.APPLICATION_JSON).content(AdrTestVector.BODY))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.result_code").value("E1001"));
	}

	@Test
	void 결재_경로는_HMAC_없이_결재_API로_간다() throws Exception {
		// 결재 API는 기본이 꺼져 있어 404다. 401이 아니면 필터를 지나간 것이다
		mvc.perform(post("/v1/transfers/52001/approvals").contentType(MediaType.APPLICATION_JSON)
				.content("{\"decision\":\"APPROVED\"}")).andExpect(status().isNotFound());
	}

	@Test
	void 상태_확인은_HMAC_없이_열린다() throws Exception {
		mvc.perform(get("/actuator/health")).andExpect(status().isOk());
	}
}
