package pqc.transfer.gateway;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import pqc.transfer.accept.AcceptCommand;
import pqc.transfer.accept.AcceptResult;
import pqc.transfer.accept.TransferAcceptService;
import pqc.transfer.domain.TransferStatus;

/**
 * 앱 전체에서 필터가 등록되어 있는지 확인한다(설정 → 키 → 필터 → MVC). 실제 DB가 필요하다(앱이 시작하려면).
 * 접수 서비스는 가짜로 두고, 필터가 확인한 값이 컨트롤러를 거쳐 서비스까지 그대로 가는지 본다.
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

	@MockitoBean
	TransferAcceptService accepts;

	MockHttpServletRequestBuilder signed(byte[] body) {
		return post(AdrTestVector.PATH).contentType(MediaType.APPLICATION_JSON).content(body)
				.header(GatewayRequestVerifier.CORPORATION_ID, AdrTestVector.CORPORATION_ID)
				.header(GatewayRequestVerifier.CRYPTO_MODE, AdrTestVector.MODE)
				.header(GatewayRequestVerifier.REQUEST_HASH, AdrTestVector.REQUEST_HASH)
				.header(GatewayRequestVerifier.TIMESTAMP, Long.toString(AdrTestVector.TIMESTAMP))
				.header(GatewayRequestVerifier.SIGNATURE, AdrTestVector.SIGNATURE);
	}

	@Test
	void 시험_값_표의_요청은_필터를_통과해_접수된다() throws Exception {
		when(accepts.accept(any())).thenReturn(new AcceptResult(false, 52001, TransferStatus.PENDING_APPROVAL, null,
				Instant.parse("2026-11-23T05:50:13.987Z")));

		mvc.perform(signed(AdrTestVector.BODY)).andExpect(status().isCreated())
				.andExpect(jsonPath("$.transfer_id").value(52001))
				.andExpect(jsonPath("$.processed_at").value("2026-11-23T05:50:13Z"));

		verify(accepts).accept(new AcceptCommand(1001, "HYBRID", AdrTestVector.REQUEST_HASH, "ACME-20261123-000123",
				"1002345678901", "088", "1109876543210", 1_500_000));
	}

	@Test
	void 본문을_바꾸면_401_E1001() throws Exception {
		mvc.perform(signed(AdrTestVector.BODY_JSON.replace("1500000", "9500000").getBytes(StandardCharsets.UTF_8)))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.result_code").value("E1001"));
		verify(accepts, never()).accept(any());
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
