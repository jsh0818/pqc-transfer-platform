package pqc.transfer.web;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import pqc.transfer.accept.AcceptCommand;
import pqc.transfer.accept.AcceptException;
import pqc.transfer.accept.AcceptResult;
import pqc.transfer.accept.TransferAcceptService;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.domain.TransferStatus;
import pqc.transfer.gateway.GatewayCaller;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** 접수 API의 입력 확인과 응답 형식. 접수 서비스와 HMAC 필터는 빼고, DB 없이 돈다. */
@WebMvcTest(TransferController.class)
class TransferControllerTest {

	static final String HASH = "a".repeat(64);
	static final GatewayCaller CALLER = new GatewayCaller(1001, "HYBRID", HASH);
	static final JsonMapper JSON = JsonMapper.builder().build();
	/** 전문 규격 2-3 예시. */
	static final String VALID = """
			{"idempotency_key":"ACME-20261123-000123","corporation_id":1001,"from_account_no":"1002345678901",\
			"to_bank_code":"088","to_account_no":"1109876543210","amount":"1500000","currency":"KRW",\
			"memo":"11월 거래대금","requested_at":"2026-11-23T05:50:12Z"}""";

	@Autowired
	MockMvc mvc;

	@MockitoBean
	TransferAcceptService service;

	ResultActions send(String body) throws Exception {
		return mvc.perform(post("/v1/transfers").requestAttr(GatewayCaller.ATTRIBUTE, CALLER)
				.contentType(MediaType.APPLICATION_JSON).content(body));
	}

	/** 정상 본문에서 항목 하나만 바꾼다. json이 null이면 항목을 뺀다. */
	static String with(String field, String json) {
		ObjectNode node = (ObjectNode) JSON.readTree(VALID);
		if (json == null) {
			node.remove(field);
		}
		else {
			node.set(field, JSON.readTree(json));
		}
		return JSON.writeValueAsString(node);
	}

	void expectInvalid(ResultActions result) throws Exception {
		result.andExpect(status().isBadRequest())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
				.andExpect(jsonPath("$.result_code").value("E1000"))
				.andExpect(jsonPath("$.message").value(ErrorCode.INVALID_REQUEST.message()));
		verify(service, never()).accept(any());
	}

	void willReturn(boolean duplicate, TransferStatus status, String acceptedAt) {
		when(service.accept(any())).thenReturn(new AcceptResult(duplicate, 52001, status, null, Instant.parse(acceptedAt)));
	}

	// 정상

	@Test
	void 새로_접수하면_201_0000() throws Exception {
		willReturn(false, TransferStatus.PENDING_APPROVAL, "2026-11-23T05:50:13.987654Z");

		send(VALID).andExpect(status().isCreated())
				.andExpect(content().json("""
						{"result_code":"0000","message":"이체 요청이 접수되었습니다","transfer_id":52001,
						 "status":"PENDING_APPROVAL","processed_at":"2026-11-23T05:50:13Z"}""",
						org.springframework.test.json.JsonCompareMode.STRICT));
		verify(service).accept(new AcceptCommand(1001, "HYBRID", HASH, "ACME-20261123-000123", "1002345678901", "088",
				"1109876543210", 1_500_000));
	}

	@Test
	void 중복_요청이면_200_E2001과_기존_이체의_지금_상태() throws Exception {
		willReturn(true, TransferStatus.APPROVED, "2026-11-23T05:50:00Z");

		send(VALID).andExpect(status().isOk())
				.andExpect(jsonPath("$.result_code").value("E2001"))
				.andExpect(jsonPath("$.transfer_id").value(52001))
				.andExpect(jsonPath("$.status").value("APPROVED"))
				.andExpect(jsonPath("$.processed_at").value("2026-11-23T05:50:00Z")); // 0초도 생략하지 않는다
	}

	static Stream<Arguments> 받는_값() {
		return Stream.of(
				Arguments.of("memo", null),
				Arguments.of("memo", "\"\""),
				Arguments.of("memo", "\"" + "🙏".repeat(20) + "\""), // 길이는 char(40)가 아니라 문자(20) 수
				Arguments.of("idempotency_key", "\"" + "k".repeat(8) + "\""),
				Arguments.of("idempotency_key", "\"" + "k".repeat(64) + "\""),
				Arguments.of("amount", "\"1\""),
				Arguments.of("amount", "\"999999999999999\""),
				Arguments.of("requested_at", "\"2026-11-23T14:50:12.123+09:00\""));
	}

	@ParameterizedTest
	@MethodSource("받는_값")
	void 제약_안의_값은_받는다(String field, String json) throws Exception {
		willReturn(false, TransferStatus.APPROVED, "2026-11-23T05:50:13Z");
		send(with(field, json)).andExpect(status().isCreated());
	}

	// 형식 오류

	@ParameterizedTest
	@ValueSource(strings = { "idempotency_key", "corporation_id", "from_account_no", "to_bank_code", "to_account_no",
			"amount", "currency", "requested_at" })
	void 필수_항목이_없거나_null이면_E1000(String field) throws Exception {
		expectInvalid(send(with(field, null)));
		expectInvalid(send(with(field, "null")));
	}

	static Stream<Arguments> 거부하는_값() {
		return Stream.of(
				Arguments.of("idempotency_key", "\"short-7\""),
				Arguments.of("idempotency_key", "\"" + "k".repeat(65) + "\""),
				Arguments.of("idempotency_key", "\"KEY\\u0000-000123\""),
				Arguments.of("idempotency_key", "\"KEY\\n-000123\""),
				Arguments.of("idempotency_key", "\"KEY\\u0085-000123\""),
				Arguments.of("idempotency_key", "12345678"),
				Arguments.of("corporation_id", "\"1001\""),
				Arguments.of("corporation_id", "1001.0"),
				Arguments.of("corporation_id", "0"),
				Arguments.of("corporation_id", "-1001"),
				Arguments.of("corporation_id", "99999999999999999999"),
				Arguments.of("corporation_id", "1002"), // 게이트웨이가 확인한 기업(1001)과 다르다
				Arguments.of("from_account_no", "\"123456789\""),
				Arguments.of("from_account_no", "\"12345678901234567\""),
				Arguments.of("from_account_no", "\"100-2345-6789\""),
				Arguments.of("from_account_no", "\"１００２３４５６７８９０１\""), // 전각 숫자
				Arguments.of("from_account_no", "1002345678901"),
				Arguments.of("to_bank_code", "\"88\""),
				Arguments.of("to_bank_code", "88"),
				Arguments.of("to_account_no", "\"abcdefghij\""),
				Arguments.of("amount", "1500000"),
				Arguments.of("amount", "\"0\""),
				Arguments.of("amount", "\"-1\""),
				Arguments.of("amount", "\"0100\""),
				Arguments.of("amount", "\"1.5\""),
				Arguments.of("amount", "\"1e5\""),
				Arguments.of("amount", "\"1000000000000000\""), // 16자리
				Arguments.of("currency", "\"USD\""),
				Arguments.of("currency", "\"krw\""),
				Arguments.of("memo", "null"),
				Arguments.of("memo", "\"" + "가".repeat(21) + "\""),
				Arguments.of("memo", "\"줄\\t바꿈\""),
				Arguments.of("requested_at", "\"2026-11-23\""),
				Arguments.of("requested_at", "\"2026-11-23T05:50:12\""), // 시간대 없음
				Arguments.of("requested_at", "1795413012"));
	}

	@ParameterizedTest
	@MethodSource("거부하는_값")
	void 제약을_어기면_E1000(String field, String json) throws Exception {
		expectInvalid(send(with(field, json)));
	}

	@ParameterizedTest
	@ValueSource(strings = { "\\ud800", "\\udc00", "\\udc00\\ud800" })
	void 짝_없는_서로게이트는_E1000(String escaped) throws Exception {
		// JSON 라이브러리로 다시 쓰면 값이 바뀔 수 있어 문자열을 직접 끼운다
		expectInvalid(send(VALID.replace("11월 거래대금", escaped)));
	}

	@Test
	void 같은_키가_두_번이면_E1000() throws Exception {
		expectInvalid(send(VALID.replace("\"currency\"", "\"amount\":\"9500000\",\"currency\"")));
	}

	@Test
	void 정의되지_않은_항목이_있으면_E1000() throws Exception {
		expectInvalid(send(with("status", "\"APPROVED\"")));
		expectInvalid(send(with("security", "{}"))); // 게이트웨이는 transfer만 넘긴다
	}

	@ParameterizedTest
	@ValueSource(strings = { "", "null", "[]", "\"text\"", "{", "not json" })
	void 객체가_아니거나_깨진_본문은_E1000(String body) throws Exception {
		expectInvalid(send(body));
	}

	@Test
	void 본문_뒤에_다른_내용이_있으면_E1000() throws Exception {
		expectInvalid(send(VALID + "{}"));
		expectInvalid(send(VALID + VALID));
	}

	@Test
	void JSON이_아닌_Content_Type은_E1000() throws Exception {
		expectInvalid(mvc.perform(post("/v1/transfers").requestAttr(GatewayCaller.ATTRIBUTE, CALLER)
				.contentType(MediaType.TEXT_PLAIN).content(VALID)));
	}

	// 거부와 오류

	@Test
	void 실패한_이체의_재시도에는_failure_code를_준다() throws Exception {
		when(service.accept(any())).thenReturn(new AcceptResult(true, 52001, TransferStatus.FAILED, "E2002",
				Instant.parse("2026-11-23T05:50:13Z")));
		send(VALID).andExpect(status().isOk()).andExpect(jsonPath("$.result_code").value("E2001"))
				.andExpect(jsonPath("$.status").value("FAILED")).andExpect(jsonPath("$.failure_code").value("E2002"));
	}

	@Test
	void 실패가_아니면_failure_code_항목이_없다() throws Exception {
		willReturn(false, TransferStatus.POSTED, "2026-11-23T05:50:13Z");
		send(VALID).andExpect(status().isCreated()).andExpect(jsonPath("$.failure_code").doesNotHaveJsonPath());
	}

	@ParameterizedTest
	@EnumSource(value = ErrorCode.class, names = { "ACCOUNT_UNAVAILABLE", "KEY_REUSED", "INSUFFICIENT_BALANCE",
			"PAYEE_UNAVAILABLE" })
	void 접수_거부는_정해진_코드와_상태로_답하고_기존_이체를_알려_주지_않는다(ErrorCode code) throws Exception {
		when(service.accept(any())).thenThrow(new AcceptException(code));
		send(VALID).andExpect(status().is(code.httpStatus()))
				.andExpect(jsonPath("$.result_code").value(code.code()))
				.andExpect(jsonPath("$.message").value(code.message()))
				.andExpect(jsonPath("$.transfer_id").doesNotExist());
	}

	@Test
	void 필터를_거치지_않은_요청은_처리하지_않고_E9000() throws Exception {
		// 헤더를 흉내 내도 속성이 없으면 기업을 믿지 않는다
		mvc.perform(post("/v1/transfers").contentType(MediaType.APPLICATION_JSON).content(VALID)
				.header("X-Pqc-Corporation-Id", "1001").header("X-Pqc-Crypto-Mode", "HYBRID")
				.header("X-Pqc-Request-Hash", HASH))
				.andExpect(status().isInternalServerError())
				.andExpect(jsonPath("$.result_code").value("E9000"));
		verify(service, never()).accept(any());
	}
}
