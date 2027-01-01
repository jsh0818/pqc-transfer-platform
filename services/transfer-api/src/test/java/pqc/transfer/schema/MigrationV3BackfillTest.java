package pqc.transfer.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * 이미 데이터가 있는 V2 DB에 V3를 적용하는 경우(ADR-0006 6번). MigrationV2BackfillTest처럼 시험용 스키마를 따로 만든다.
 * 넣는 문장이 트리거 함수를 거치므로, 이 시험의 연결은 기본 스키마(currentSchema)를 시험용으로 둔다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest
class MigrationV3BackfillTest {

	@Value("${spring.datasource.url}")
	String url;
	@Value("${spring.datasource.username}")
	String username;
	@Value("${spring.datasource.password}")
	String password;

	String schema;
	JdbcTemplate jdbc;
	long corp;
	long system;

	@BeforeEach
	void 준비() {
		schema = "v3_backfill_" + System.nanoTime();
		jdbc = new JdbcTemplate(new DriverManagerDataSource(url + "?currentSchema=" + schema, username, password));
		migrate("2");
		corp = id("INSERT INTO corporation (name, biz_reg_no, crypto_mode, crypto_floor) "
				+ "VALUES ('A', '1', 'LEGACY', 'LEGACY') RETURNING id");
		system = id("SELECT id FROM app_user WHERE corporation_id = ? AND role = 'SYSTEM'", corp);
	}

	@AfterEach
	void 정리() {
		jdbc.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
	}

	void migrate(String target) {
		Flyway.configure().dataSource(new DriverManagerDataSource(url, username, password)).schemas(schema)
				.locations("classpath:db/migration").target(target).load().migrate();
	}

	long id(String sql, Object... args) {
		return jdbc.queryForObject(sql, Long.class, args);
	}

	long account(String no, String status, long balance) {
		return id("INSERT INTO account (corporation_id, account_no, status, balance) VALUES (?, ?, ?, ?) RETURNING id", corp,
				no, status, balance);
	}

	long transfer(String key, long account, long amount, String status) {
		return id("""
				INSERT INTO transfer_request (corporation_id, idempotency_key, from_account_id, to_bank_code, to_account_no,
				                              amount, status, required_approvals, maker_user_id, request_hash, crypto_mode_used)
				VALUES (?, ?, ?, '088', '1109876543210', ?, ?, 1, ?, 'h', 'LEGACY') RETURNING id""", corp, key, account,
				amount, status, system);
	}

	/** V2 형태(금액 없음)의 전표와 분개를 한 문장으로 넣는다. 나눠 넣으면 분개마다 커밋되어 V1의 R2 검사에 걸린다. */
	void oldJournal(long transfer, long debit, long credit, long amount) {
		long journal = id("INSERT INTO journal (transfer_id, kind) VALUES (?, 'TRANSFER') RETURNING id", transfer);
		jdbc.update("INSERT INTO ledger_entry (journal_id, account_id, side, amount) "
				+ "VALUES (?, ?, 'DEBIT', ?), (?, ?, 'CREDIT', ?)", journal, debit, amount, journal, credit, amount);
	}

	List<String> strings(String sql) {
		return jdbc.queryForList(sql, String.class);
	}

	@Test
	void 처음_잔액_전표가_생기고_멈춰_있던_APPROVED는_기록되거나_이유와_함께_FAILED가_된다() {
		long a = account("A", "ACTIVE", 1_000);
		long frozen = account("FROZEN", "FROZEN", 500);
		long c = account("C", "ACTIVE", 800);
		long d = account("D", "ACTIVE", 200);
		account("EMPTY", "ACTIVE", 0);
		transfer("K1", a, 700, "APPROVED");
		transfer("K2", a, 700, "APPROVED");         // K1이 먼저 나가 잔액이 모자란다
		transfer("K3", a, 300, "APPROVED");         // 남은 300은 보낼 수 있다
		transfer("K4", frozen, 100, "APPROVED");
		transfer("K5", a, 1, "PENDING_APPROVAL");
		transfer("K6", a, 1, "REJECTED");
		oldJournal(transfer("K7", c, 200, "POSTED"), c, d, 200);

		migrate("3");

		assertEquals(List.of("K1 POSTED -", "K2 FAILED E2002", "K3 POSTED -", "K4 FAILED E2005", "K5 PENDING_APPROVAL -",
				"K6 REJECTED -", "K7 POSTED -"), strings("SELECT idempotency_key || ' ' || status || ' ' "
						+ "|| COALESCE(failure_code, '-') FROM transfer_request ORDER BY idempotency_key"));
		assertEquals(List.of("A 0", "C 800", "D 200", "EMPTY 0", "FROZEN 500", "GL-CLEARING 0", "GL-OPENING 0"),
				strings("SELECT account_no || ' ' || balance FROM account ORDER BY account_no"));
		// D의 잔액은 K7로 이미 설명되므로 처음 잔액 전표가 없다
		assertEquals(List.of("A 1000", "C 1000", "FROZEN 500"), strings("SELECT a.account_no || ' ' || j.amount "
				+ "FROM journal j JOIN ledger_entry e ON e.journal_id = j.id AND e.side = 'CREDIT' "
				+ "JOIN account a ON a.id = e.account_id WHERE j.kind = 'OPENING' ORDER BY a.account_no"));
		assertEquals(List.of("K1 700", "K3 300", "K7 200"), strings("SELECT t.idempotency_key || ' ' || j.amount "
				+ "FROM journal j JOIN transfer_request t ON t.id = j.transfer_id ORDER BY t.idempotency_key"));
		assertEquals(List.of(), strings("SELECT a.account_no FROM account a WHERE a.kind = 'CUSTOMER' AND a.balance <> "
				+ "(SELECT COALESCE(SUM(CASE side WHEN 'CREDIT' THEN amount ELSE -amount END), 0) "
				+ "FROM ledger_entry e WHERE e.account_id = a.id)"));
		// 채우는 동안 끈 추가 전용 트리거(R3)가 다시 켜졌는지
		assertThrows(DataAccessException.class, () -> jdbc.update("UPDATE journal SET amount = amount"));
	}

	@Test
	void 데이터가_없는_DB에도_적용된다() {
		migrate("3");
		assertEquals(0, id("SELECT count(*) FROM journal"));
	}

	void expectStopped(String reason) {
		String message = assertThrows(FlywayException.class, () -> migrate("3")).getMessage();
		assertTrue(message.contains(reason), message);
		assertEquals("2", strings("SELECT max(version) FROM flyway_schema_history WHERE success").get(0));
		assertEquals(0, id("SELECT count(*) FROM account WHERE account_no LIKE 'GL-%'"), "반쯤 적용되면 안 된다");
	}

	@Test
	void 원장_합계가_잔액보다_크면_멈추고_아무것도_바꾸지_않는다() {
		long a = account("A", "ACTIVE", 1_000);
		long b = account("B", "ACTIVE", 199);
		oldJournal(transfer("K1", a, 200, "POSTED"), a, b, 200);
		expectStopped("원장 합계가 잔액보다 크다");
	}

	@Test
	void 전표_없는_POSTED가_있으면_멈춘다() {
		transfer("K1", account("A", "ACTIVE", 1_000), 200, "POSTED");
		expectStopped("상태와 전표 유무가 맞지 않는다");
	}
}
