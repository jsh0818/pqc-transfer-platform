package pqc.transfer.ledger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.IllegalTransactionStateException;
import pqc.transfer.accept.AcceptCommand;
import pqc.transfer.accept.AcceptException;
import pqc.transfer.accept.AcceptResult;
import pqc.transfer.accept.TransferAcceptService;
import pqc.transfer.approval.ApprovalException;
import pqc.transfer.approval.ApprovalService;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.domain.AppUser;
import pqc.transfer.domain.ApprovalPolicy;
import pqc.transfer.domain.Corporation;
import pqc.transfer.domain.Decision;
import pqc.transfer.domain.TransferRequest;
import pqc.transfer.domain.TransferStatus;
import pqc.transfer.domain.UserRole;
import pqc.transfer.repository.AppUserRepository;
import pqc.transfer.repository.ApprovalPolicyRepository;
import pqc.transfer.repository.CorporationRepository;
import pqc.transfer.repository.TransferRequestRepository;

/**
 * 접수·결재에서 원장 기록까지(ADR-0006 2, 3번).
 * 커밋할 때 도는 DB 검사(R2, R13)와 거부했을 때의 롤백까지 보려고 실제로 커밋하고, 끝나면 직접 지운다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest(properties = "pqc.bank-code=999")
@Import(LedgerTestData.class)
@ExtendWith(OutputCaptureExtension.class)
class LedgerPostingTest {

	static final String OWN_BANK = "999";
	static final String OTHER_BANK = "088";
	static final long NEEDS_APPROVAL = 1_000; // 이 금액부터 승인 1명

	@Autowired
	TransferAcceptService accepts;
	@Autowired
	ApprovalService approvals;
	@Autowired
	LedgerService ledger;
	@Autowired
	LedgerTestData data;
	@Autowired
	CorporationRepository corporations;
	@Autowired
	AppUserRepository users;
	@Autowired
	ApprovalPolicyRepository policies;
	@Autowired
	TransferRequestRepository transfers;
	@Autowired
	JdbcTemplate jdbc;

	long corpId;
	long payeeCorpId;
	long checkerId;
	long from;
	long to;
	String fromNo;
	String toNo;

	@BeforeEach
	void 준비() {
		String unique = String.format("%015d", System.nanoTime() % 1_000_000_000_000_000L);
		fromNo = "1" + unique;
		toNo = "2" + unique;
		corpId = corporations.save(new Corporation("원장" + unique, "L" + unique, "LEGACY", "LEGACY")).getId();
		payeeCorpId = corporations.save(new Corporation("입금" + unique, "P" + unique, "LEGACY", "LEGACY")).getId();
		checkerId = users.save(new AppUser(corpId, "lc" + unique, UserRole.CHECKER)).getId();
		policies.save(new ApprovalPolicy(corpId, 0, 0));
		policies.save(new ApprovalPolicy(corpId, NEEDS_APPROVAL, 1));
		from = data.openAccount(corpId, fromNo, 5_000);
		to = data.openAccount(payeeCorpId, toNo, 100);
	}

	@AfterEach
	void 정리() {
		// 두 기업의 계좌가 한 전표에 있을 수 있다. 앞에서 전표를 통째로 지우므로 순서는 상관없다
		data.deleteCorporation(corpId);
		data.deleteCorporation(payeeCorpId);
	}

	AcceptResult accept(String key, String bank, String accountNo, long amount) {
		return accepts.accept(new AcceptCommand(corpId, "LEGACY", "hash-" + key, key, fromNo, bank, accountNo, amount));
	}

	ErrorCode rejected(String key, String bank, String accountNo, long amount) {
		ErrorCode code = assertThrows(AcceptException.class, () -> accept(key, bank, accountNo, amount)).getErrorCode();
		assertTrue(transfers.findByCorporationIdAndIdempotencyKey(corpId, key).isEmpty(), "거부된 요청이 저장됨");
		return code;
	}

	void freeze(long accountId) {
		jdbc.update("UPDATE account SET status = 'FROZEN' WHERE id = ?", accountId);
	}

	void expectBalances(long fromBalance, long toBalance) {
		assertEquals(fromBalance, data.balance(from));
		assertEquals(toBalance, data.balance(to));
		assertEquals(0, data.mismatchedAccounts(corpId));
		assertEquals(0, data.mismatchedAccounts(payeeCorpId));
	}

	@Test
	void 타_은행_이체는_출금_계좌_차변과_은행_내부_계좌_대변으로_바로_기록된다() {
		AcceptResult result = accept("KEY-0001", OTHER_BANK, "1109876543210", 999);
		assertEquals(TransferStatus.POSTED, result.status());
		assertEquals(List.of(fromNo + " DEBIT 999", "GL-CLEARING CREDIT 999"), data.entries(result.transferId()));
		expectBalances(4_001, 100);
		assertEquals(0, jdbc.queryForObject("SELECT balance FROM account WHERE account_no = 'GL-CLEARING'", Long.class));
	}

	@Test
	void 우리_은행_이체는_다른_기업의_입금_계좌_잔액까지_늘린다() {
		AcceptResult result = accept("KEY-0001", OWN_BANK, toNo, 999);
		assertEquals(TransferStatus.POSTED, result.status());
		assertEquals(List.of(fromNo + " DEBIT 999", toNo + " CREDIT 999"), data.entries(result.transferId()));
		expectBalances(4_001, 1_099);
	}

	@Test
	void 타_은행_계좌번호가_우리_계좌와_같아도_우리_계좌에_넣지_않는다() {
		AcceptResult result = accept("KEY-0001", OTHER_BANK, toNo, 10);
		assertEquals(List.of(fromNo + " DEBIT 10", "GL-CLEARING CREDIT 10"), data.entries(result.transferId()));
		AcceptResult sameNumber = accept("KEY-0002", OTHER_BANK, fromNo, 10); // 다른 은행이면 출금 계좌번호와 같아도 된다
		assertEquals(TransferStatus.POSTED, sameNumber.status());
		expectBalances(4_980, 100);
	}

	@Test
	void 출금_계좌로_다시_보내면_E1000() {
		assertEquals(ErrorCode.INVALID_REQUEST, rejected("KEY-0001", OWN_BANK, fromNo, 10));
		expectBalances(5_000, 100);
	}

	@Test
	void 잔액을_모두_보낼_수_있고_1원이라도_모자라면_E2002이며_채운_뒤_같은_키로_다시_보낼_수_있다() {
		jdbc.update("DELETE FROM approval_policy WHERE corporation_id = ? AND amount_from > 0", corpId); // 모두 승인 없음
		assertEquals(ErrorCode.INSUFFICIENT_BALANCE, rejected("KEY-0001", OTHER_BANK, "1109876543210", 5_001));
		expectBalances(5_000, 100);
		data.addBalance(from, 1);
		assertEquals(TransferStatus.POSTED, accept("KEY-0001", OTHER_BANK, "1109876543210", 5_001).status());
		expectBalances(0, 100);
	}

	@Test
	void 없는_입금_계좌와_동결된_입금_계좌는_똑같이_E2012이고_계좌번호는_로그에_남기지_않는다(CapturedOutput output) {
		String missing = "3" + toNo.substring(1);
		assertEquals(ErrorCode.PAYEE_UNAVAILABLE, rejected("KEY-0001", OWN_BANK, missing, 10));
		freeze(to);
		assertEquals(ErrorCode.PAYEE_UNAVAILABLE, rejected("KEY-0002", OWN_BANK, toNo, 10));
		// 승인을 기다릴 금액도 접수 때 확인한다
		assertEquals(ErrorCode.PAYEE_UNAVAILABLE, rejected("KEY-0003", OWN_BANK, toNo, NEEDS_APPROVAL));
		assertTrue(output.getAll().contains("(E2012): 기업 " + corpId));
		assertFalse(output.getAll().contains(missing) || output.getAll().contains(toNo));
		expectBalances(5_000, 100);
	}

	@Test
	void 승인을_기다릴_이체도_접수_때_잔액이_모자라면_E2002() {
		assertEquals(ErrorCode.INSUFFICIENT_BALANCE, rejected("KEY-0001", OTHER_BANK, "1109876543210", 5_001));
		// 잔액이 모자라면 입금 계좌가 있는지 없는지 알려 주지 않는다
		assertEquals(ErrorCode.INSUFFICIENT_BALANCE, rejected("KEY-0002", OWN_BANK, "3" + toNo.substring(1), 5_001));
	}

	@Test
	void 승인을_기다리는_동안은_돈이_빠지지_않고_마지막_승인_때_기록된다() {
		AcceptResult pending = accept("KEY-0001", OWN_BANK, toNo, 3_000);
		assertEquals(TransferStatus.PENDING_APPROVAL, pending.status());
		assertEquals(List.of(), data.entries(pending.transferId()));
		expectBalances(5_000, 100);

		assertEquals(TransferStatus.POSTED,
				approvals.decide(pending.transferId(), checkerId, Decision.APPROVED, null).status());
		assertEquals(TransferStatus.POSTED, transfers.findById(pending.transferId()).orElseThrow().getStatus());
		expectBalances(2_000, 3_100);
	}

	@Test
	void 거절하면_기록하지_않는다() {
		long id = accept("KEY-0001", OWN_BANK, toNo, 3_000).transferId();
		approvals.decide(id, checkerId, Decision.REJECTED, "중복 청구");
		assertEquals(List.of(), data.entries(id));
		expectBalances(5_000, 100);
	}

	void expectFailedOnApproval(long transferId, String reason) {
		assertEquals(TransferStatus.FAILED, approvals.decide(transferId, checkerId, Decision.APPROVED, null).status());
		TransferRequest saved = transfers.findById(transferId).orElseThrow();
		assertEquals(TransferStatus.FAILED, saved.getStatus());
		assertEquals(reason, saved.getFailureCode());
		assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM approval WHERE transfer_id = ?", Long.class, transferId),
				"승인 기록은 남아야 한다");
		assertEquals(List.of(), data.entries(transferId));
	}

	@Test
	void 마지막_승인_때_잔액이_모자라면_FAILED이고_재시도는_그_결과를_받는다() {
		long first = accept("KEY-0001", OTHER_BANK, "1109876543210", 3_000).transferId();
		AcceptResult second = accept("KEY-0002", OTHER_BANK, "1109876543210", 3_000); // 금액을 묶어 두지 않아 접수된다
		assertNull(second.failureCode());
		approvals.decide(first, checkerId, Decision.APPROVED, null);
		expectFailedOnApproval(second.transferId(), "E2002");
		expectBalances(2_000, 100);

		data.addBalance(from, 10_000); // 잔액이 다시 생겨도 FAILED는 끝난 상태다
		AcceptResult retry = accept("KEY-0002", OTHER_BANK, "1109876543210", 3_000);
		assertTrue(retry.duplicate());
		assertEquals(TransferStatus.FAILED, retry.status());
		assertEquals("E2002", retry.failureCode());
		assertEquals(ErrorCode.ALREADY_PROCESSED, assertThrows(ApprovalException.class,
				() -> approvals.decide(second.transferId(), checkerId, Decision.APPROVED, null)).getErrorCode());
	}

	@Test
	void 마지막_승인_때_출금_계좌가_동결이면_E2005로_FAILED() {
		long id = accept("KEY-0001", OWN_BANK, toNo, 3_000).transferId();
		freeze(from);
		expectFailedOnApproval(id, "E2005");
		expectBalances(5_000, 100);
	}

	@Test
	void 마지막_승인_때_입금_계좌가_동결이면_E2012로_FAILED() {
		long id = accept("KEY-0001", OWN_BANK, toNo, 3_000).transferId();
		freeze(to);
		expectFailedOnApproval(id, "E2012");
		expectBalances(5_000, 100);
	}

	@Test
	void 기록_중_서버_오류가_나면_승인까지_모두_롤백된다() {
		long id = accept("KEY-0001", OWN_BANK, toNo, 3_000).transferId();
		// 입금 계좌 잔액을 bigint 최댓값으로 두면 전표를 쓴 뒤 잔액을 늘리는 마지막 단계에서 DB 오류가 난다
		jdbc.update("UPDATE account SET balance = ? WHERE id = ?", Long.MAX_VALUE, to);
		assertNotNull(assertThrows(DataAccessException.class,
				() -> approvals.decide(id, checkerId, Decision.APPROVED, null)));
		assertEquals(TransferStatus.PENDING_APPROVAL, transfers.findById(id).orElseThrow().getStatus());
		assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM approval WHERE transfer_id = ?", Long.class, id));
		assertEquals(List.of(), data.entries(id));
		assertEquals(5_000, data.balance(from));
	}

	@Test
	void 트랜잭션_없이_기록하려_하면_거부한다() {
		TransferRequest transfer = transfers.findById(accept("KEY-0001", OTHER_BANK, "1109876543210", 3_000).transferId())
				.orElseThrow();
		assertThrows(IllegalTransactionStateException.class, () -> ledger.post(transfer));
	}
}
