package pqc.transfer.schema;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

/**
 * V3가 DB에 건 원장 규칙(R2, R3, R13, 내부 계좌, 실패 이유)을 서비스 없이 SQL로 확인한다.
 * 커밋 때 도는 검사는 SET CONSTRAINTS ALL IMMEDIATE로 앞당겨 본다. 시험마다 롤백된다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest
@Transactional
class LedgerSchemaV3Test {

	@Autowired
	JdbcTemplate jdbc;

	long corp;
	long from;
	long to;
	long transfer;

	@BeforeEach
	void 준비() {
		corp = id("INSERT INTO corporation (name, biz_reg_no, crypto_mode, crypto_floor) "
				+ "VALUES ('V3시험', 'V3-TEST', 'LEGACY', 'LEGACY') RETURNING id");
		from = id("INSERT INTO account (corporation_id, account_no, balance) VALUES (?, '5002345678901', 1000) RETURNING id", corp);
		to = id("INSERT INTO account (corporation_id, account_no) VALUES (?, '5002345678902') RETURNING id", corp);
		transfer = id("""
				INSERT INTO transfer_request (corporation_id, idempotency_key, from_account_id, to_bank_code, to_account_no,
				                              amount, status, required_approvals, maker_user_id, request_hash, crypto_mode_used)
				SELECT ?, 'V3-KEY-1', ?, '999', '5002345678902', 100, 'APPROVED', 0, id, 'h', 'LEGACY'
				  FROM app_user WHERE corporation_id = ? AND role = 'SYSTEM' RETURNING id""", corp, from, corp);
	}

	long id(String sql, Object... args) {
		return jdbc.queryForObject(sql, Long.class, args);
	}

	long journal(long amount) {
		return id("INSERT INTO journal (transfer_id, kind, amount) VALUES (?, 'TRANSFER', ?) RETURNING id", transfer, amount);
	}

	void entry(long journal, long account, String side, long amount) {
		jdbc.update("INSERT INTO ledger_entry (journal_id, account_id, side, amount) VALUES (?, ?, ?, ?)", journal, account,
				side, amount);
	}

	long posted() {
		long journal = journal(100);
		entry(journal, from, "DEBIT", 100);
		entry(journal, to, "CREDIT", 100);
		jdbc.update("UPDATE transfer_request SET status = 'POSTED' WHERE id = ?", transfer);
		return journal;
	}

	void commitChecks() {
		jdbc.execute("SET CONSTRAINTS ALL IMMEDIATE");
	}

	void blocked(String reason, Runnable action) {
		String message = assertThrows(DataAccessException.class, action::run).getMostSpecificCause().getMessage();
		assertTrue(message.contains(reason), message);
	}

	@Test
	void 전표와_분개와_상태가_맞으면_통과한다() {
		posted();
		assertDoesNotThrow(this::commitChecks);
	}

	@Test
	void 분개가_없는_전표는_막힌다() {
		journal(100);
		jdbc.update("UPDATE transfer_request SET status = 'POSTED' WHERE id = ?", transfer);
		blocked("R2 위반", this::commitChecks);
	}

	@Test
	void 차변과_대변이_다르면_막힌다() {
		long journal = journal(100);
		entry(journal, from, "DEBIT", 100);
		entry(journal, to, "CREDIT", 99);
		jdbc.update("UPDATE transfer_request SET status = 'POSTED' WHERE id = ?", transfer);
		blocked("R2 위반", this::commitChecks);
	}

	@Test
	void 확정된_전표에_같은_금액의_차변과_대변을_덧붙여도_막힌다() {
		long journal = posted();
		commitChecks();
		jdbc.execute("SET CONSTRAINTS ALL DEFERRED");
		entry(journal, from, "DEBIT", 5);
		entry(journal, to, "CREDIT", 5);
		blocked("R2 위반", this::commitChecks);
	}

	@Test
	void 전표_금액이_이체_금액과_다르면_막힌다() {
		blocked("fk_journal_transfer_amount", () -> journal(99));
	}

	@Test
	void 전표_없이_POSTED로_바꾸면_막힌다() {
		jdbc.update("UPDATE transfer_request SET status = 'POSTED' WHERE id = ?", transfer);
		blocked("R13 위반", this::commitChecks);
	}

	@Test
	void POSTED가_아닌_이체에_전표만_만들면_막힌다() {
		long journal = journal(100);
		entry(journal, from, "DEBIT", 100);
		entry(journal, to, "CREDIT", 100);
		blocked("R13 위반", this::commitChecks);
	}

	@Test
	void 기록된_이체의_상태를_되돌리면_막힌다() {
		posted();
		commitChecks();
		blocked("R13 위반", () -> jdbc.update("UPDATE transfer_request SET status = 'APPROVED' WHERE id = ?", transfer));
	}

	@Test
	void 같은_이체의_전표를_두_번_만들_수_없다() {
		posted();
		blocked("ux_journal_transfer", () -> journal(100));
	}

	@Test
	void 전표는_고치거나_지울_수_없다() {
		long journal = posted();
		blocked("", () -> jdbc.update("DELETE FROM journal WHERE id = ?", journal));
	}

	@Test
	void 처음_잔액_전표는_이체를_가리킬_수_없다() {
		blocked("ck_journal_opening", () -> jdbc
				.update("INSERT INTO journal (transfer_id, kind, amount) VALUES (?, 'OPENING', 100)", transfer));
	}

	@Test
	void 이체_전표는_이체가_있어야_한다() {
		blocked("ck_journal_opening", () -> jdbc.update("INSERT INTO journal (kind, amount) VALUES ('TRANSFER', 100)"));
	}

	@Test
	void FAILED에는_이유가_있어야_한다() {
		blocked("ck_transfer_failure",
				() -> jdbc.update("UPDATE transfer_request SET status = 'FAILED' WHERE id = ?", transfer));
	}

	@Test
	void FAILED가_아니면_이유를_적을_수_없다() {
		blocked("ck_transfer_failure",
				() -> jdbc.update("UPDATE transfer_request SET failure_code = 'E2002' WHERE id = ?", transfer));
	}

	@Test
	void 정해진_실패_이유만_적을_수_있다() {
		blocked("ck_transfer_failure_code", () -> jdbc
				.update("UPDATE transfer_request SET status = 'FAILED', failure_code = 'E9000' WHERE id = ?", transfer));
	}

	@Test
	void 내부_계좌의_잔액은_늘_0이다() {
		blocked("ck_account_internal_balance",
				() -> jdbc.update("UPDATE account SET balance = 1 WHERE account_no = 'GL-CLEARING'"));
	}

	@Test
	void 기업이_없는_고객_계좌는_만들_수_없다() {
		blocked("ck_account_owner", () -> jdbc.update("INSERT INTO account (account_no) VALUES ('5002345678903')"));
	}

	@Test
	void 내부_계좌는_기업을_가질_수_없다() {
		blocked("ck_account_owner", () -> jdbc
				.update("UPDATE account SET corporation_id = ? WHERE account_no = 'GL-CLEARING'", corp));
	}
}
