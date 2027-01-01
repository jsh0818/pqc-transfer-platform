package pqc.transfer.accept;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.persistence.EntityManager;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;
import pqc.transfer.domain.Account;
import pqc.transfer.domain.ApprovalPolicy;
import pqc.transfer.domain.Corporation;
import pqc.transfer.domain.TransferRequest;
import pqc.transfer.domain.TransferStatus;
import pqc.transfer.domain.UserRole;
import pqc.transfer.gateway.GatewaySigner;
import pqc.transfer.repository.AccountRepository;
import pqc.transfer.repository.AppUserRepository;
import pqc.transfer.repository.ApprovalPolicyRepository;
import pqc.transfer.repository.CorporationRepository;
import pqc.transfer.repository.TransferRequestRepository;

/**
 * 서명된 HTTP 요청 → HMAC 필터 → 접수 → PostgreSQL까지 한 번에 확인한다. 실제 DB가 필요하다.
 * 시험마다 롤백되어 DB에 남지 않는다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest(properties = "pqc.gateway.hmac-keys=" + GatewaySigner.KEYS)
@AutoConfigureMockMvc
@Transactional
@ExtendWith(OutputCaptureExtension.class)
class TransferAcceptIntegrationTest {

	static final String ACCOUNT = "3002345678901";
	static final String OTHER_ACCOUNT = "3002345678902";
	static final String KEY = "ACCEPT-0001";

	@Autowired
	MockMvc mvc;
	@Autowired
	CorporationRepository corporations;
	@Autowired
	AppUserRepository users;
	@Autowired
	AccountRepository accounts;
	@Autowired
	ApprovalPolicyRepository policies;
	@Autowired
	TransferRequestRepository transfers;
	@Autowired
	JdbcTemplate jdbc;
	@Autowired
	EntityManager em;

	long corpId;
	long otherCorpId;

	@BeforeEach
	void 준비() {
		corpId = corporations.save(new Corporation("접수시험기업", "333-33-33331", "HYBRID", "LEGACY")).getId();
		otherCorpId = corporations.save(new Corporation("접수시험기업2", "333-33-33332", "HYBRID", "LEGACY")).getId();
		accounts.save(new Account(corpId, ACCOUNT, 1_000_000_000L));
		accounts.save(new Account(otherCorpId, OTHER_ACCOUNT, 1_000_000_000L));
		policies.save(new ApprovalPolicy(corpId, 0, 0)); // 1천만 원 미만은 승인 없음
		policies.save(new ApprovalPolicy(corpId, 10_000_000, 1));
		policies.save(new ApprovalPolicy(corpId, 100_000_000, 2));
	}

	static String body(long corporationId, String key, String account, long amount, String requestedAt) {
		return "{\"amount\":\"" + amount + "\",\"corporation_id\":" + corporationId + ",\"currency\":\"KRW\","
				+ "\"from_account_no\":\"" + account + "\",\"idempotency_key\":\"" + key + "\",\"memo\":\"비밀메모\","
				+ "\"requested_at\":\"" + requestedAt + "\",\"to_account_no\":\"1109876543210\",\"to_bank_code\":\"088\"}";
	}

	String body(String key, long amount) {
		return body(corpId, key, ACCOUNT, amount, "2026-11-23T05:50:12Z");
	}

	ResultActions send(long corporationId, String body) throws Exception {
		return mvc.perform(GatewaySigner.transfer(corporationId, body));
	}

	void expectRejected(ResultActions result, int status, String code) throws Exception {
		result.andExpect(status().is(status)).andExpect(jsonPath("$.result_code").value(code))
				.andExpect(jsonPath("$.transfer_id").doesNotExist());
	}

	long count(long corporationId) {
		return jdbc.queryForObject("SELECT count(*) FROM transfer_request WHERE corporation_id = ?", Long.class,
				corporationId);
	}

	/** SQL로 바꾼 값을 JPA가 다시 읽게 한다. */
	void sql(String sql, Object... args) {
		em.flush();
		assertEquals(1, jdbc.update(sql, args));
		em.clear();
	}

	@Test
	void 소액은_바로_POSTED로_접수되고_모든_값이_저장된다() throws Exception {
		Instant before = Instant.now();
		send(corpId, body(KEY, 1_500_000)).andExpect(status().isCreated())
				.andExpect(jsonPath("$.result_code").value("0000"))
				.andExpect(jsonPath("$.status").value("POSTED"));

		TransferRequest t = transfers.findByCorporationIdAndIdempotencyKey(corpId, KEY).orElseThrow();
		assertEquals(accounts.findByAccountNoAndCorporationId(ACCOUNT, corpId).orElseThrow().getId(), t.getFromAccountId());
		assertEquals(1_500_000, t.getAmount());
		assertEquals(0, t.getRequiredApprovals());
		assertEquals(1_000_000_000L - 1_500_000, jdbc.queryForObject("SELECT balance FROM account WHERE account_no = ?",
				Long.class, ACCOUNT));
		assertEquals("HYBRID", t.getCryptoModeUsed());
		assertEquals(64, t.getRequestHash().length());
		assertEquals(users.findByCorporationIdAndRole(corpId, UserRole.SYSTEM).orElseThrow().getId(), t.getMakerUserId());
		assertEquals("088|1109876543210", jdbc.queryForObject(
				"SELECT to_bank_code || '|' || to_account_no FROM transfer_request WHERE id = ?", String.class, t.getId()));
		// DB의 requested_at은 전문의 값(2026-11-23)이 아니라 서버가 접수한 시각이다
		assertFalse(t.getRequestedAt().isBefore(before.minusMillis(1)));
		assertTrue(Duration.between(before, t.getRequestedAt()).compareTo(Duration.ofMinutes(1)) < 0);
	}

	@Test
	void 고액은_정책의_승인_수로_대기한다() throws Exception {
		send(corpId, body("ACCEPT-1000", 10_000_000)).andExpect(status().isCreated())
				.andExpect(jsonPath("$.status").value("PENDING_APPROVAL"));
		send(corpId, body("ACCEPT-2000", 100_000_000)).andExpect(status().isCreated());
		assertEquals(1, transfers.findByCorporationIdAndIdempotencyKey(corpId, "ACCEPT-1000").orElseThrow()
				.getRequiredApprovals());
		assertEquals(2, transfers.findByCorporationIdAndIdempotencyKey(corpId, "ACCEPT-2000").orElseThrow()
				.getRequiredApprovals());
	}

	@Test
	void 정책이_없는_기업은_소액도_승인_1명을_기다린다() throws Exception {
		send(otherCorpId, body(otherCorpId, KEY, OTHER_ACCOUNT, 1, "2026-11-23T05:50:12Z"))
				.andExpect(status().isCreated()).andExpect(jsonPath("$.status").value("PENDING_APPROVAL"));
		assertEquals(1, transfers.findByCorporationIdAndIdempotencyKey(otherCorpId, KEY).orElseThrow()
				.getRequiredApprovals());
	}

	@Test
	void 같은_요청을_다시_보내면_E2001과_같은_이체이고_한_건만_남는다() throws Exception {
		send(corpId, body(KEY, 1_500_000)).andExpect(status().isCreated());
		TransferRequest first = transfers.findByCorporationIdAndIdempotencyKey(corpId, KEY).orElseThrow();
		// 접수 시각을 과거로 옮길 수 없으므로(R12), 응답의 시각이 저장된 접수 시각과 같은지로 본다
		send(corpId, body(KEY, 1_500_000)).andExpect(status().isOk())
				.andExpect(jsonPath("$.result_code").value("E2001"))
				.andExpect(jsonPath("$.transfer_id").value(first.getId()))
				.andExpect(jsonPath("$.status").value("POSTED"))
				.andExpect(jsonPath("$.processed_at").value(first.getRequestedAt()
						.truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString()));
		assertEquals(1, count(corpId));
	}

	@Test
	void 접수_뒤에_계좌가_동결되고_기업이_정지되고_거절돼도_재시도는_기존_이체의_지금_상태를_준다() throws Exception {
		send(corpId, body(KEY, 10_000_000)).andExpect(status().isCreated());
		sql("UPDATE account SET status = 'FROZEN' WHERE account_no = ?", ACCOUNT);
		sql("UPDATE app_user SET active = false WHERE corporation_id = ? AND role = 'SYSTEM'", corpId);
		sql("UPDATE transfer_request SET status = 'REJECTED' WHERE corporation_id = ?", corpId);

		send(corpId, body(KEY, 10_000_000)).andExpect(status().isOk())
				.andExpect(jsonPath("$.result_code").value("E2001"))
				.andExpect(jsonPath("$.status").value(TransferStatus.REJECTED.name()));
	}

	@Test
	void 같은_키에_다른_금액이면_409_E2011이고_기존_이체는_그대로다() throws Exception {
		send(corpId, body(KEY, 1_500_000)).andExpect(status().isCreated());
		expectRejected(send(corpId, body(KEY, 9_500_000)), 409, "E2011");
		assertEquals(1, count(corpId));
		assertEquals(1_500_000, transfers.findByCorporationIdAndIdempotencyKey(corpId, KEY).orElseThrow().getAmount());
	}

	/** 같은 순간이라도 글자가 다르면 해시가 다르다. 재시도할 때 requested_at을 새로 만들면 안 되는 이유다(전문 규격 1장). */
	@Test
	void 재시도의_requested_at은_글자까지_같아야_한다() throws Exception {
		send(corpId, body(KEY, 1_500_000)).andExpect(status().isCreated());
		expectRejected(send(corpId, body(corpId, KEY, ACCOUNT, 1_500_000, "2026-11-23T05:50:12+00:00")), 409, "E2011");
		expectRejected(send(corpId, body(corpId, KEY, ACCOUNT, 1_500_000, "2026-11-23T05:50:30Z")), 409, "E2011");
	}

	@Test
	void 다른_기업이_같은_키를_써도_서로_영향이_없다() throws Exception {
		send(corpId, body(KEY, 1_500_000)).andExpect(status().isCreated());
		send(otherCorpId, body(otherCorpId, KEY, OTHER_ACCOUNT, 1_500_000, "2026-11-23T05:50:12Z"))
				.andExpect(status().isCreated()).andExpect(jsonPath("$.result_code").value("0000"));
	}

	@Test
	void 다른_기업_계좌와_없는_계좌와_동결_계좌는_똑같이_422_E2005다() throws Exception {
		String other = send(corpId, body(corpId, "ACCEPT-0002", OTHER_ACCOUNT, 1_000, "2026-11-23T05:50:12Z"))
				.andExpect(status().is(422)).andReturn().getResponse().getContentAsString();
		String missing = send(corpId, body(corpId, "ACCEPT-0003", "3999999999999", 1_000, "2026-11-23T05:50:12Z"))
				.andExpect(status().is(422)).andReturn().getResponse().getContentAsString();
		sql("UPDATE account SET status = 'FROZEN' WHERE account_no = ?", ACCOUNT);
		ResultActions frozen = send(corpId, body("ACCEPT-0004", 1_000));
		expectRejected(frozen, 422, "E2005");
		assertEquals(missing, other);
		assertEquals(missing, frozen.andReturn().getResponse().getContentAsString());
		assertEquals(0, count(corpId));
	}

	@Test
	void 거부된_요청은_키를_쓰지_않은_것이라_고친_뒤_같은_키로_다시_보낼_수_있다() throws Exception {
		sql("UPDATE account SET status = 'FROZEN' WHERE account_no = ?", ACCOUNT);
		expectRejected(send(corpId, body(KEY, 1_000)), 422, "E2005");
		sql("UPDATE account SET status = 'ACTIVE' WHERE account_no = ?", ACCOUNT);
		send(corpId, body(KEY, 1_000)).andExpect(status().isCreated());
	}

	@Test
	void SYSTEM_계정을_끄면_그_기업의_새_접수가_막힌다() throws Exception {
		sql("UPDATE app_user SET active = false WHERE corporation_id = ? AND role = 'SYSTEM'", corpId);
		expectRejected(send(corpId, body(KEY, 1_000)), 422, "E2005");
		assertEquals(0, count(corpId));
	}

	@Test
	void DB에_없는_기업이면_설정_문제라_E9000() throws Exception {
		long unknown = 9_000_000_000_000_000L;
		expectRejected(send(unknown, body(unknown, KEY, ACCOUNT, 1_000, "2026-11-23T05:50:12Z")), 500, "E9000");
	}

	@Test
	void 로그에_이체_본문을_남기지_않는다(CapturedOutput output) throws Exception {
		send(corpId, body(KEY, 7_654_321)).andExpect(status().isCreated());
		send(corpId, body(KEY, 7_654_322)).andExpect(status().isConflict());
		send(corpId, body(corpId, KEY, ACCOUNT, 7_654_321, "잘못된시각")).andExpect(status().isBadRequest());
		assertTrue(output.getAll().contains("이체 접수: 이체 "));
		for (String secret : new String[] { ACCOUNT, "1109876543210", "765432", "비밀메모", KEY, "잘못된시각" }) {
			assertFalse(output.getAll().contains(secret), "로그에 남음: " + secret);
		}
	}
}
