package pqc.transfer.approval;

import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import pqc.transfer.domain.Approval;
import pqc.transfer.domain.AppUser;
import pqc.transfer.domain.Decision;
import pqc.transfer.domain.TransferRequest;
import pqc.transfer.domain.TransferStatus;
import pqc.transfer.domain.UserRole;
import pqc.transfer.ledger.LedgerService;
import pqc.transfer.repository.AppUserRepository;
import pqc.transfer.repository.ApprovalRepository;
import pqc.transfer.repository.TransferRequestRepository;

/**
 * 결재(maker-checker) 엔진. 위협 모델 T6(내부자 단독 이체)의 방어선이다.
 *
 * 여기서 지키는 규칙: 결재자는 활성 상태의 CHECKER이고 이체(출금 계좌)와 같은 기업 소속이어야 한다,
 * 만든 사람은 승인할 수 없다(R4), 이미 처리된 이체는 결재할 수 없다,
 * 한 사람이 같은 이체를 두 번 결재할 수 없다, 거절에는 사유가 있어야 한다,
 * 접수 시점에 저장한 필요 승인 수가 차야 승인된다(정책이 나중에 바뀌어도 그 이체의 기준은 그대로).
 * 마지막 승인은 원장 기록까지 한 트랜잭션이다(ADR-0006). 결과는 POSTED이고, 그사이 잔액이 모자라거나 계좌가 막혔으면 FAILED다.
 * 인증 계층(W7 어드민)은 "누구인지"만 알려 준다. "이 이체를 결재해도 되는지"는 도메인 규칙이라 여기서 확인한다.
 *
 * 다른 기업 결재자에게는 이체가 있는지 알려 주지 않으려고 NOT_FOUND(E2008)로 답한다(상태 조회와 같은 방침).
 */
@Service
public class ApprovalService {

	private static final Logger log = LoggerFactory.getLogger(ApprovalService.class);

	private final TransferRequestRepository transfers;
	private final ApprovalRepository approvals;
	private final AppUserRepository users;
	private final LedgerService ledger;

	public ApprovalService(TransferRequestRepository transfers, ApprovalRepository approvals,
			AppUserRepository users, LedgerService ledger) {
		this.transfers = transfers;
		this.approvals = approvals;
		this.users = users;
		this.ledger = ledger;
	}

	@Transactional
	public ApprovalResult decide(long transferId, long checkerUserId, Decision decision, String reason) {
		// 거절에는 사유가 필요하다(OpenAPI). DB를 열기 전에 막는다.
		if (decision == Decision.REJECTED && (reason == null || reason.isBlank())) {
			throw new ApprovalException(ErrorCode.INVALID_REQUEST);
		}

		// 이체 행을 잠가서 같은 이체에 대한 동시 결재를 한 번에 하나씩 처리한다.
		TransferRequest transfer = transfers.findByIdForUpdate(transferId)
				.orElseThrow(() -> new ApprovalException(ErrorCode.NOT_FOUND));

		// 자격 확인이 먼저다. 자격 없는 사람에게 이체의 상태를 알려 주지 않는다.
		AppUser checker = users.findById(checkerUserId)
				.orElseThrow(() -> new ApprovalException(ErrorCode.NOT_AUTHORIZED));
		// 이체의 기업은 출금 계좌의 기업과 같다(R11, DB 복합 외래키)
		if (!checker.getCorporationId().equals(transfer.getCorporationId())) {
			throw new ApprovalException(ErrorCode.NOT_FOUND);
		}
		if (!checker.isActive() || checker.getRole() != UserRole.CHECKER) {
			throw new ApprovalException(ErrorCode.NOT_AUTHORIZED);
		}

		if (transfer.getStatus() != TransferStatus.PENDING_APPROVAL) {
			throw new ApprovalException(ErrorCode.ALREADY_PROCESSED);
		}
		if (transfer.getMakerUserId().equals(checkerUserId)) {
			throw new ApprovalException(ErrorCode.SAME_USER);
		}
		if (approvals.existsByTransferIdAndCheckerUserId(transferId, checkerUserId)) {
			throw new ApprovalException(ErrorCode.DUPLICATE_APPROVER);
		}

		List<Approval> previous = approvals.findByTransferIdOrderByStepNo(transferId);
		approvals.save(new Approval(transferId, previous.size() + 1, checkerUserId, decision, reason));

		int required = transfer.getRequiredApprovals(); // 승인 대기면 1 이상(DB CHECK)
		int approved = (int) previous.stream().filter(a -> a.getDecision() == Decision.APPROVED).count();

		if (decision == Decision.REJECTED) {
			transfer.reject();
		}
		else {
			approved++;
			if (approved >= required) {
				transfer.approve();
				postToLedger(transfer);
			}
		}
		return new ApprovalResult(transfer.getStatus(), approved, required);
	}

	/** 기록할 수 없어도 결재는 남긴다. 예외를 던지면 결재까지 롤백되어 누가 승인했는지 사라진다. */
	private void postToLedger(TransferRequest transfer) {
		ledger.post(transfer).ifPresentOrElse(reason -> {
			transfer.fail(reason.code());
			log.warn("승인된 이체를 기록하지 못함: 이체 {}, 기업 {}, 이유 {}", transfer.getId(), transfer.getCorporationId(),
					reason.code());
		}, transfer::post);
	}
}
