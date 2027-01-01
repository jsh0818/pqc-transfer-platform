package pqc.transfer.ledger;

import java.sql.Types;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.domain.TransferRequest;

/**
 * 복식부기 원장 기록(ADR-0006). 위협 T8(원장 불일치)의 방어선이다.
 *
 * 전표 하나에 출금 계좌 차변(DEBIT)과 상대 계좌 대변(CREDIT)을 같은 금액으로 적고, 계좌 잔액을 같은 트랜잭션에서 바꾼다.
 * 타 은행 이체의 상대 계좌는 은행 내부 계좌 {@value #CLEARING}이고, 내부 계좌의 잔액은 바꾸지 않는다.
 *
 * 접수·승인과 반드시 같은 트랜잭션이어야 해서(승인만 되고 기록이 안 된 이체를 만들지 않음) 트랜잭션 없이 부르면 실패한다.
 * 계좌를 JPA 엔티티로 읽지 않는다. 같은 트랜잭션에서 먼저 읽어 둔 엔티티는 잠근 뒤에도 옛 잔액을 들고 있을 수 있다.
 */
@Service
public class LedgerService {

	/** 타 은행으로 나갈 돈을 적는 내부 계좌(V3). */
	static final String CLEARING = "GL-CLEARING";

	private static final Pattern BANK_CODE = Pattern.compile("[0-9]{3}");

	private final JdbcClient jdbc;
	private final String ownBankCode;

	public LedgerService(JdbcClient jdbc, @Value("${pqc.bank-code}") String ownBankCode) {
		if (!BANK_CODE.matcher(ownBankCode).matches()) {
			throw new IllegalStateException("우리 은행 코드 설정 오류(PQC_BANK_CODE): 숫자 3자리여야 함");
		}
		this.jdbc = jdbc;
		this.ownBankCode = ownBankCode;
	}

	/** 출금 계좌로 다시 보내는 이체인가. */
	public boolean isSameAccount(String fromAccountNo, String toBankCode, String toAccountNo) {
		return ownBankCode.equals(toBankCode) && fromAccountNo.equals(toAccountNo);
	}

	/**
	 * 지금 기록할 수 있는지 잠그지 않고 본다. 승인을 기다릴 이체를 접수할 때 쓴다.
	 * 금액을 묶어 두지 않으므로 마지막 승인 때 {@link #post}가 다시 확인한다.
	 *
	 * @return 기록할 수 없는 이유. 없으면 비어 있다
	 */
	@Transactional(propagation = Propagation.MANDATORY)
	public Optional<ErrorCode> check(TransferRequest transfer) {
		return problem(transfer, read(transfer, ""));
	}

	/**
	 * 계좌를 잠그고 전표·분개·잔액을 기록한다. 이체 상태는 부르는 쪽이 바꾼다.
	 *
	 * @return 기록하지 못한 이유. 이때는 아무것도 쓰지 않는다. 기록했으면 비어 있다
	 */
	@Transactional(propagation = Propagation.MANDATORY)
	public Optional<ErrorCode> post(TransferRequest transfer) {
		// 두 계좌를 늘 ID 순서로 잠가 서로 반대로 보내는 이체끼리 교착되지 않게 한다.
		// FOR UPDATE는 이체를 넣을 때 외래키가 거는 KEY SHARE와 충돌해 같은 계좌의 동시 접수가 교착된다(ADR-0006 5번)
		Accounts accounts = read(transfer, " FOR NO KEY UPDATE");
		Optional<ErrorCode> problem = problem(transfer, accounts);
		if (problem.isPresent()) {
			return problem;
		}
		long amount = transfer.getAmount();
		long toId = accounts.to() != null ? accounts.to().id() : clearingId();
		long journalId = jdbc.sql("""
				INSERT INTO journal (transfer_id, kind, amount) VALUES (:transferId, 'TRANSFER', :amount) RETURNING id""")
				.param("transferId", transfer.getId()).param("amount", amount).query(Long.class).single();
		addEntry(journalId, accounts.from().id(), "DEBIT", amount);
		addEntry(journalId, toId, "CREDIT", amount);
		addBalance(accounts.from().id(), -amount);
		if (accounts.to() != null) {
			addBalance(toId, amount);
		}
		return Optional.empty();
	}

	/** 입금 계좌를 맨 뒤에 본다. 잔액보다 먼저 보면, 잔액보다 큰 금액으로 기록을 남기지 않고 계좌가 있는지 알아볼 수 있다. */
	private Optional<ErrorCode> problem(TransferRequest transfer, Accounts accounts) {
		if (!accounts.from().active()) {
			return Optional.of(ErrorCode.ACCOUNT_UNAVAILABLE);
		}
		if (accounts.from().balance() < transfer.getAmount()) {
			return Optional.of(ErrorCode.INSUFFICIENT_BALANCE);
		}
		if (isOwnBank(transfer) && (accounts.to() == null || !accounts.to().active())) {
			return Optional.of(ErrorCode.PAYEE_UNAVAILABLE);
		}
		return Optional.empty();
	}

	private boolean isOwnBank(TransferRequest transfer) {
		return ownBankCode.equals(transfer.getToBankCode());
	}

	private record AccountRow(long id, boolean active, long balance) {
	}

	/** @param to 우리 은행의 입금 계좌. 타 은행으로 보내거나 계좌가 없으면 null */
	private record Accounts(AccountRow from, AccountRow to) {
	}

	private Accounts read(TransferRequest transfer, String lock) {
		// 타 은행이면 계좌번호가 우연히 우리 계좌와 같아도 찾지 않는다(NULL과는 아무것도 같지 않다)
		String toAccountNo = isOwnBank(transfer) ? transfer.getToAccountNo() : null;
		List<AccountRow> rows = jdbc.sql("""
				SELECT id, status = 'ACTIVE' AS active, balance FROM account
				 WHERE id = :fromId OR (account_no = :toAccountNo AND kind = 'CUSTOMER')
				 ORDER BY id""" + lock)
				.param("fromId", transfer.getFromAccountId()).param("toAccountNo", toAccountNo, Types.VARCHAR)
				.query(AccountRow.class).list();
		AccountRow from = null;
		AccountRow to = null;
		for (AccountRow row : rows) {
			if (row.id() == transfer.getFromAccountId()) {
				from = row;
			}
			else {
				to = row;
			}
		}
		if (from == null) {
			throw new IllegalStateException("출금 계좌가 없음: 이체 " + transfer.getId()); // 외래키가 있어 생길 수 없다
		}
		return new Accounts(from, to);
	}

	private long clearingId() {
		return jdbc.sql("SELECT id FROM account WHERE account_no = :no AND kind = 'INTERNAL'").param("no", CLEARING)
				.query(Long.class).single();
	}

	private void addEntry(long journalId, long accountId, String side, long amount) {
		jdbc.sql("INSERT INTO ledger_entry (journal_id, account_id, side, amount) VALUES (:journal, :account, :side, :amount)")
				.param("journal", journalId).param("account", accountId).param("side", side).param("amount", amount)
				.update();
	}

	private void addBalance(long accountId, long delta) {
		jdbc.sql("UPDATE account SET balance = balance + :delta WHERE id = :id").param("delta", delta)
				.param("id", accountId).update();
	}
}
