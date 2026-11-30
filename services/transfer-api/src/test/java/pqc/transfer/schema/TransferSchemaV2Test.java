package pqc.transfer.schema;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import pqc.transfer.domain.Account;
import pqc.transfer.domain.AppUser;
import pqc.transfer.domain.Corporation;
import pqc.transfer.domain.TransferRequest;
import pqc.transfer.domain.TransferStatus;
import pqc.transfer.domain.UserRole;
import pqc.transfer.repository.AccountRepository;
import pqc.transfer.repository.AppUserRepository;
import pqc.transfer.repository.CorporationRepository;
import pqc.transfer.repository.TransferRequestRepository;

/**
 * V2 마이그레이션이 DB에 건 규칙(R1 기업 안 멱등성, R11 같은 기업, R12 상태만 변경, SYSTEM 계정)을 확인한다.
 * 서비스 검증이 빠져도 DB가 막는지가 요점이라 리포지토리와 SQL로 직접 넣어 본다.
 * 위반하면 PostgreSQL 트랜잭션이 중단되므로 시험마다 위반은 마지막에 한 번만 한다. 시험마다 롤백된다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest
@Transactional
class TransferSchemaV2Test {

	@Autowired
	CorporationRepository corporations;
	@Autowired
	AppUserRepository users;
	@Autowired
	AccountRepository accounts;
	@Autowired
	TransferRequestRepository transfers;
	@Autowired
	DataSource dataSource;

	long corpA;
	long corpB;
	long makerA;
	long makerB;
	long accountA;
	long accountB;

	@BeforeEach
	void 준비() {
		corpA = corporations.save(new Corporation("스키마시험A", "333-33-33333", "LEGACY", "LEGACY")).getId();
		corpB = corporations.save(new Corporation("스키마시험B", "444-44-44444", "LEGACY", "LEGACY")).getId();
		makerA = users.save(new AppUser(corpA, "schema-maker-a", UserRole.MAKER)).getId();
		makerB = users.save(new AppUser(corpB, "schema-maker-b", UserRole.MAKER)).getId();
		accountA = accounts.save(new Account(corpA, "3002345678901", 1_000_000L)).getId();
		accountB = accounts.save(new Account(corpB, "4002345678901", 1_000_000L)).getId();
	}

	TransferRequest transfer(long corp, String key, long account, TransferStatus status, int required, long maker) {
		return new TransferRequest(corp, key, account, "088", "1109876543210", 1_000, status, required, maker,
				"hash", "LEGACY");
	}

	@Test
	void 다른_기업은_같은_멱등성_키를_쓸_수_있다() {
		transfers.save(transfer(corpA, "SAME-KEY", accountA, TransferStatus.APPROVED, 0, makerA));
		assertDoesNotThrow(
				() -> transfers.save(transfer(corpB, "SAME-KEY", accountB, TransferStatus.APPROVED, 0, makerB)));
	}

	@Test
	void 같은_기업은_같은_멱등성_키를_두_번_쓸_수_없다() {
		transfers.save(transfer(corpA, "SAME-KEY", accountA, TransferStatus.APPROVED, 0, makerA));
		assertThrows(DataIntegrityViolationException.class,
				() -> transfers.save(transfer(corpA, "SAME-KEY", accountA, TransferStatus.APPROVED, 0, makerA)));
	}

	@Test
	void 다른_기업_계좌에서_출금하는_이체는_DB가_막는다() {
		assertThrows(DataIntegrityViolationException.class,
				() -> transfers.save(transfer(corpA, "K-ACC", accountB, TransferStatus.APPROVED, 0, makerA)));
	}

	@Test
	void 다른_기업_사용자가_작성자인_이체는_DB가_막는다() {
		assertThrows(DataIntegrityViolationException.class,
				() -> transfers.save(transfer(corpA, "K-MAKER", accountA, TransferStatus.APPROVED, 0, makerB)));
	}

	@Test
	void 승인_대기인데_필요_승인_수가_0이면_DB가_막는다() {
		assertThrows(DataIntegrityViolationException.class,
				() -> transfers.save(transfer(corpA, "K-ZERO", accountA, TransferStatus.PENDING_APPROVAL, 0, makerA)));
	}

	@Test
	void 접수된_이체는_상태만_바꿀_수_있다() {
		long id = transfers.save(transfer(corpA, "K-IMMUT", accountA, TransferStatus.PENDING_APPROVAL, 2, makerA))
				.getId();
		JdbcTemplate jdbc = new JdbcTemplate(dataSource);

		assertEquals(1, jdbc.update("UPDATE transfer_request SET status = 'APPROVED' WHERE id = ?", id));
		assertThrows(DataIntegrityViolationException.class,
				() -> jdbc.update("UPDATE transfer_request SET amount = amount + 1 WHERE id = ?", id));
	}

	@Test
	void 접수된_이체의_필요_승인_수는_바꿀_수_없다() {
		long id = transfers.save(transfer(corpA, "K-REQ", accountA, TransferStatus.PENDING_APPROVAL, 2, makerA))
				.getId();
		assertThrows(DataIntegrityViolationException.class, () -> new JdbcTemplate(dataSource)
				.update("UPDATE transfer_request SET required_approvals = 1 WHERE id = ?", id));
	}

	@Test
	void 기업을_만들면_SYSTEM_계정이_하나_생기고_그_계정으로_이체를_기록할_수_있다() {
		AppUser system = users.findByCorporationIdAndRole(corpA, UserRole.SYSTEM).orElseThrow();
		assertEquals(Long.valueOf(corpA), system.getCorporationId());
		assertDoesNotThrow(() -> transfers
				.save(transfer(corpA, "K-SYS", accountA, TransferStatus.PENDING_APPROVAL, 1, system.getId())));
	}

	@Test
	void 한_기업에_SYSTEM_계정을_더_만들_수_없다() {
		assertThrows(DataIntegrityViolationException.class,
				() -> users.save(new AppUser(corpA, "schema-second-system", UserRole.SYSTEM)));
	}
}
