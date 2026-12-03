package pqc.transfer.approval;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;
import pqc.transfer.domain.Account;
import pqc.transfer.domain.AppUser;
import pqc.transfer.domain.ApprovalPolicy;
import pqc.transfer.domain.Corporation;
import pqc.transfer.domain.Decision;
import pqc.transfer.domain.TransferRequest;
import pqc.transfer.domain.TransferStatus;
import pqc.transfer.domain.UserRole;
import pqc.transfer.repository.AccountRepository;
import pqc.transfer.repository.AppUserRepository;
import pqc.transfer.repository.ApprovalPolicyRepository;
import pqc.transfer.repository.CorporationRepository;
import pqc.transfer.repository.TransferRequestRepository;

/**
 * 실제 PostgreSQL이 필요하다(README의 로컬 실행 1, 2번). 시험마다 롤백되어 DB에 남지 않는다.
 * POSTGRES_PASSWORD 환경변수가 있을 때만 실행한다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest
@Transactional
class ApprovalServiceTest {

	@Autowired
	ApprovalService service;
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

	long corpId;
	long makerId;
	long checker1Id;
	long checker2Id;
	long transferId;

	@BeforeEach
	void 준비() {
		Corporation corp = corporations.save(new Corporation("테스트기업", "000-00-00000", "LEGACY", "LEGACY"));
		corpId = corp.getId();
		makerId = users.save(new AppUser(corp.getId(), "maker1", UserRole.MAKER)).getId();
		checker1Id = users.save(new AppUser(corp.getId(), "checker1", UserRole.CHECKER)).getId();
		checker2Id = users.save(new AppUser(corp.getId(), "checker2", UserRole.CHECKER)).getId();
		Account account = accounts.save(new Account(corp.getId(), "1002345678901", 1_000_000_000L));
		// 1천만 원 이상은 승인 2명. 이체는 접수 시점에 이 정책으로 정한 필요 승인 수(2)를 들고 있다.
		policies.save(new ApprovalPolicy(corp.getId(), 10_000_000, 2));
		transferId = transfers.save(new TransferRequest(corpId, "KEY-" + System.nanoTime(), account.getId(), "088",
				"1109876543210", 15_000_000, TransferStatus.PENDING_APPROVAL, 2, makerId, "hash", "LEGACY")).getId();
	}

	@Test
	void 만든_사람은_자기_이체를_승인할_수_없다() {
		// CHECKER 역할인 사람이 직접 만든 이체. 자격은 있지만 자기 이체라서 막힌다(R4).
		Account account = accounts.findById(transfers.findById(transferId).orElseThrow().getFromAccountId()).orElseThrow();
		long ownId = transfers.save(new TransferRequest(corpId, "KEY-OWN-" + System.nanoTime(), account.getId(), "088",
				"1109876543210", 15_000_000, TransferStatus.PENDING_APPROVAL, 2, checker1Id, "hash", "LEGACY")).getId();
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(ownId, checker1Id, Decision.APPROVED, null));
		assertEquals(ErrorCode.SAME_USER, e.getErrorCode());
	}

	@Test
	void CHECKER_역할이_아니면_결재할_수_없다() {
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(transferId, makerId, Decision.APPROVED, null));
		assertEquals(ErrorCode.NOT_AUTHORIZED, e.getErrorCode());
	}

	@Test
	void 비활성_계정은_결재할_수_없다() {
		AppUser checker = users.findById(checker1Id).orElseThrow();
		checker.deactivate();
		users.saveAndFlush(checker);
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(transferId, checker1Id, Decision.APPROVED, null));
		assertEquals(ErrorCode.NOT_AUTHORIZED, e.getErrorCode());
	}

	@Test
	void 없는_사용자는_결재할_수_없다() {
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(transferId, 999_999_999L, Decision.APPROVED, null));
		assertEquals(ErrorCode.NOT_AUTHORIZED, e.getErrorCode());
	}

	@Test
	void 다른_기업_결재자에게는_이체가_없는_것으로_답한다() {
		Corporation other = corporations.save(new Corporation("다른기업", "111-11-11111", "LEGACY", "LEGACY"));
		long outsiderId = users.save(new AppUser(other.getId(), "outsider", UserRole.CHECKER)).getId();
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(transferId, outsiderId, Decision.APPROVED, null));
		assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
	}

	@Test
	void 거절에는_사유가_있어야_한다() {
		for (String reason : new String[] { null, "", "   " }) {
			ApprovalException e = assertThrows(ApprovalException.class,
					() -> service.decide(transferId, checker1Id, Decision.REJECTED, reason));
			assertEquals(ErrorCode.INVALID_REQUEST, e.getErrorCode());
		}
		assertEquals(TransferStatus.PENDING_APPROVAL, transfers.findById(transferId).orElseThrow().getStatus());
	}

	@Test
	void 정책이_나중에_낮아져도_접수_때_정한_필요_승인_수를_쓴다() {
		// 접수 뒤 관리자가 정책을 "승인 1명"으로 낮춘 경우. 이미 접수된 이체는 여전히 2명이 필요하다.
		policies.deleteAll(policies.findByCorporationId(corpId));
		policies.flush(); // Hibernate는 삽입을 삭제보다 먼저 보내므로, 같은 구간을 다시 넣기 전에 삭제를 먼저 반영한다
		policies.saveAndFlush(new ApprovalPolicy(corpId, 10_000_000, 1));

		ApprovalResult first = service.decide(transferId, checker1Id, Decision.APPROVED, null);
		assertEquals(2, first.requiredApprovals());
		assertEquals(TransferStatus.PENDING_APPROVAL, first.status());
	}

	@Test
	void SYSTEM_계정은_결재할_수_없다() {
		// 기업을 만들면 DB가 SYSTEM 계정을 하나 만든다(V2 트리거)
		long systemId = users.findByCorporationIdAndRole(corpId, UserRole.SYSTEM).orElseThrow().getId();
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(transferId, systemId, Decision.APPROVED, null));
		assertEquals(ErrorCode.NOT_AUTHORIZED, e.getErrorCode());
	}

	@Test
	void 승인이_끝난_뒤의_결재는_막힌다() {
		service.decide(transferId, checker1Id, Decision.APPROVED, null);
		service.decide(transferId, checker2Id, Decision.APPROVED, null);
		long checker3Id = users.save(new AppUser(
				users.findById(checker1Id).orElseThrow().getCorporationId(), "checker3", UserRole.CHECKER)).getId();
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(transferId, checker3Id, Decision.APPROVED, null));
		assertEquals(ErrorCode.ALREADY_PROCESSED, e.getErrorCode());
	}

	@Test
	void 필요한_승인_수가_차야_승인된다() {
		ApprovalResult first = service.decide(transferId, checker1Id, Decision.APPROVED, null);
		assertEquals(TransferStatus.PENDING_APPROVAL, first.status());
		assertEquals(1, first.approvedCount());
		assertEquals(2, first.requiredApprovals());

		ApprovalResult second = service.decide(transferId, checker2Id, Decision.APPROVED, null);
		assertEquals(TransferStatus.APPROVED, second.status());
	}

	@Test
	void 같은_사람이_두_번_결재할_수_없다() {
		service.decide(transferId, checker1Id, Decision.APPROVED, null);
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(transferId, checker1Id, Decision.APPROVED, null));
		assertEquals(ErrorCode.DUPLICATE_APPROVER, e.getErrorCode());
	}

	@Test
	void 거절하면_바로_거절되고_이후_결재는_막힌다() {
		ApprovalResult rejected = service.decide(transferId, checker1Id, Decision.REJECTED, "금액 확인 필요");
		assertEquals(TransferStatus.REJECTED, rejected.status());

		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(transferId, checker2Id, Decision.APPROVED, null));
		assertEquals(ErrorCode.ALREADY_PROCESSED, e.getErrorCode());
	}

	@Test
	void 없는_이체는_찾을_수_없다() {
		ApprovalException e = assertThrows(ApprovalException.class,
				() -> service.decide(999_999_999L, checker1Id, Decision.APPROVED, null));
		assertEquals(ErrorCode.NOT_FOUND, e.getErrorCode());
	}
}
