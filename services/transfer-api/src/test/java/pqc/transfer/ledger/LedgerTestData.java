package pqc.transfer.ledger;

import java.util.List;
import org.springframework.boot.test.context.TestComponent;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

/** 실제로 커밋하는 시험(동시성, 커밋 때의 DB 검사)이 함께 쓰는 데이터 준비와 정리. */
@TestComponent
public class LedgerTestData {

	private final JdbcTemplate jdbc;
	private final TransactionTemplate tx;

	public LedgerTestData(JdbcTemplate jdbc, TransactionTemplate tx) {
		this.jdbc = jdbc;
		this.tx = tx;
	}

	/** 처음 잔액의 전표(OPENING)까지 만들어, 잔액과 원장 합계가 처음부터 맞는 계좌를 만든다. */
	public long openAccount(long corporationId, String accountNo, long balance) {
		return tx.execute(status -> {
			long id = jdbc.queryForObject(
					"INSERT INTO account (corporation_id, account_no, balance) VALUES (?, ?, ?) RETURNING id", Long.class,
					corporationId, accountNo, balance);
			if (balance > 0) {
				deposit(id, balance);
			}
			return id;
		});
	}

	/** 잔액을 늘리고 같은 금액의 전표를 만든다. */
	public void addBalance(long accountId, long amount) {
		tx.executeWithoutResult(status -> {
			jdbc.update("UPDATE account SET balance = balance + ? WHERE id = ?", amount, accountId);
			deposit(accountId, amount);
		});
	}

	private void deposit(long accountId, long amount) {
		long journal = jdbc.queryForObject("INSERT INTO journal (kind, amount) VALUES ('OPENING', ?) RETURNING id",
				Long.class, amount);
		jdbc.update("""
				INSERT INTO ledger_entry (journal_id, account_id, side, amount)
				SELECT ?, id, 'DEBIT', ? FROM account WHERE account_no = 'GL-OPENING'""", journal, amount);
		jdbc.update("INSERT INTO ledger_entry (journal_id, account_id, side, amount) VALUES (?, ?, 'CREDIT', ?)", journal,
				accountId, amount);
	}

	public long balance(long accountId) {
		return jdbc.queryForObject("SELECT balance FROM account WHERE id = ?", Long.class, accountId);
	}

	/** 잔액이 원장 합계(대변 − 차변)와 다른 이 기업의 계좌 수. 늘 0이어야 한다(T8). */
	public long mismatchedAccounts(long corporationId) {
		return jdbc.queryForObject("""
				SELECT count(*) FROM account a
				 WHERE a.corporation_id = ?
				   AND a.balance <> (SELECT COALESCE(SUM(CASE side WHEN 'CREDIT' THEN amount ELSE -amount END), 0)
				                       FROM ledger_entry e WHERE e.account_id = a.id)""", Long.class, corporationId);
	}

	/** 이체 전표의 분개를 "계좌번호 방향 금액" 모양으로 읽는다. */
	public List<String> entries(long transferId) {
		return jdbc.queryForList("""
				SELECT a.account_no || ' ' || e.side || ' ' || e.amount
				  FROM journal j JOIN ledger_entry e ON e.journal_id = j.id JOIN account a ON a.id = e.account_id
				 WHERE j.transfer_id = ? ORDER BY e.id""", String.class, transferId);
	}

	/**
	 * 기업의 데이터를 모두 지운다. 원장은 추가만 허용해(R3) 보통은 지울 수 없으므로, 이 트랜잭션에서만 트리거를 끈다.
	 * 슈퍼유저만 할 수 있는 설정이다. 개발·CI의 DB 계정은 postgres 이미지가 슈퍼유저로 만든다.
	 */
	public void deleteCorporation(long corporationId) {
		tx.executeWithoutResult(status -> {
			jdbc.execute("SET LOCAL session_replication_role = replica");
			List<Long> journals = jdbc.queryForList("""
					SELECT DISTINCT e.journal_id FROM ledger_entry e JOIN account a ON a.id = e.account_id
					 WHERE a.corporation_id = ?""", Long.class, corporationId);
			for (Long journal : journals) {
				jdbc.update("DELETE FROM ledger_entry WHERE journal_id = ?", journal);
				jdbc.update("DELETE FROM journal WHERE id = ?", journal);
			}
			jdbc.update("DELETE FROM approval WHERE transfer_id IN (SELECT id FROM transfer_request WHERE corporation_id = ?)",
					corporationId);
			for (String table : List.of("transfer_request", "approval_policy", "account", "app_user")) {
				jdbc.update("DELETE FROM " + table + " WHERE corporation_id = ?", corporationId);
			}
			jdbc.update("DELETE FROM corporation WHERE id = ?", corporationId);
		});
	}
}
