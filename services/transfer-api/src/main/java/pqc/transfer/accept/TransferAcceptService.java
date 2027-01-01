package pqc.transfer.accept;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import pqc.transfer.approval.ApprovalRules;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.domain.Account;
import pqc.transfer.domain.AppUser;
import pqc.transfer.domain.TransferRequest;
import pqc.transfer.domain.TransferStatus;
import pqc.transfer.domain.UserRole;
import pqc.transfer.ledger.LedgerService;
import pqc.transfer.repository.AccountRepository;
import pqc.transfer.repository.AppUserRepository;
import pqc.transfer.repository.ApprovalPolicyRepository;
import pqc.transfer.repository.TransferRequestRepository;

/**
 * 이체 접수(전문 규격 5장 6~7단계). 위협 T3·T4(재전송, 중복·동시 요청)의 마지막 방어선이다.
 *
 * 순서: 멱등성 키 확인 → 기업의 SYSTEM 계정 → 출금 계좌 → 필요 승인 수 → 저장 → 잔액·입금 계좌 확인과 원장 기록.
 * 키를 맨 먼저 본다. 접수된 뒤 계좌가 동결되거나 정책이 바뀌어도, 재시도에는 처음과 같은 이체를 돌려줘야 한다.
 *
 * 잔액과 입금 계좌를 저장한 뒤에 보는 이유: 먼저 보면, 같은 키의 앞 요청이 방금 돈을 빼 간 것을 잔액 부족으로 잘못 알고
 * 재시도에 E2001 대신 E2002를 줄 수 있다. 저장한 쪽만 확인하고, 거부하면 예외로 저장까지 롤백한다.
 *
 * 한도(E2004)는 한도 기능을 만들 때 확인한다. 아직 접수에서는 보지 않는다.
 */
@Service
public class TransferAcceptService {

	private static final Logger log = LoggerFactory.getLogger(TransferAcceptService.class);

	private final TransferRequestRepository transfers;
	private final AccountRepository accounts;
	private final AppUserRepository users;
	private final ApprovalPolicyRepository policies;
	private final LedgerService ledger;
	private final Clock clock;

	public TransferAcceptService(TransferRequestRepository transfers, AccountRepository accounts,
			AppUserRepository users, ApprovalPolicyRepository policies, LedgerService ledger, Clock clock) {
		this.transfers = transfers;
		this.accounts = accounts;
		this.users = users;
		this.policies = policies;
		this.ledger = ledger;
		this.clock = clock;
	}

	/** READ COMMITTED여야 insertIfAbsent가 0을 돌려준 뒤 앞 트랜잭션이 커밋한 이체를 읽을 수 있다. */
	@Transactional(isolation = Isolation.READ_COMMITTED)
	public AcceptResult accept(AcceptCommand command) {
		var existing = transfers.findByCorporationIdAndIdempotencyKey(command.corporationId(), command.idempotencyKey());
		if (existing.isPresent()) {
			return duplicate(existing.get(), command);
		}

		// 게이트웨이 이체의 작성자는 기업의 SYSTEM 계정이다(ADR-0003). 기업이 있으면 DB가 반드시 만들어 둔다.
		AppUser system = users.findByCorporationIdAndRole(command.corporationId(), UserRole.SYSTEM)
				.orElseThrow(() -> new IllegalStateException(
						"게이트웨이에 등록된 기업이 DB에 없음: " + command.corporationId())); // 설정이 어긋난 우리 문제 → E9000
		if (!system.isActive()) {
			log.warn("접수 정지된 기업(SYSTEM 계정 비활성): {}", command.corporationId());
			throw new AcceptException(ErrorCode.ACCOUNT_UNAVAILABLE);
		}
		Account account = accounts.findByAccountNoAndCorporationId(command.fromAccountNo(), command.corporationId())
				.filter(Account::isActive)
				.orElseThrow(() -> new AcceptException(ErrorCode.ACCOUNT_UNAVAILABLE));

		if (ledger.isSameAccount(command.fromAccountNo(), command.toBankCode(), command.toAccountNo())) {
			throw new AcceptException(ErrorCode.INVALID_REQUEST);
		}

		int required = ApprovalRules.requiredApprovals(policies.findByCorporationId(command.corporationId()),
				command.amount());
		TransferStatus status = required == 0 ? TransferStatus.POSTED : TransferStatus.PENDING_APPROVAL;

		int inserted = transfers.insertIfAbsent(command.corporationId(), command.idempotencyKey(), account.getId(),
				command.toBankCode(), command.toAccountNo(), command.amount(), status.name(), required, system.getId(),
				command.requestHash(), command.cryptoMode(), clock.instant());
		// 방금 넣었어도 DB에서 다시 읽는다. 재시도 때와 똑같은 값(시각의 자릿수 포함)으로 답하기 위해서다
		TransferRequest saved = transfers
				.findByCorporationIdAndIdempotencyKey(command.corporationId(), command.idempotencyKey())
				.orElseThrow(() -> new IllegalStateException("접수한 이체를 다시 읽지 못함"));
		if (inserted == 0) {
			return duplicate(saved, command);
		}
		// 승인이 필요 없으면 지금 기록하고, 필요하면 지금 잔액으로 확인만 한다
		(required == 0 ? ledger.post(saved) : ledger.check(saved)).ifPresent(reason -> {
			if (reason == ErrorCode.PAYEE_UNAVAILABLE) {
				// 우리 은행 계좌번호를 찾아보는 시도일 수 있어 기업별로 셀 수 있게 남긴다(위협 모델 T14)
				log.warn("입금 계좌를 쓸 수 없음(E2012): 기업 {}", command.corporationId());
			}
			throw new AcceptException(reason);
		});
		return result(false, saved);
	}

	/** 같은 키로 이미 접수된 이체가 있다. 내용까지 같으면 정상 재시도, 다르면 키를 잘못 쓴 것이다. */
	private static AcceptResult duplicate(TransferRequest existing, AcceptCommand command) {
		if (!existing.getRequestHash().equals(command.requestHash())) {
			throw new AcceptException(ErrorCode.KEY_REUSED);
		}
		return result(true, existing);
	}

	private static AcceptResult result(boolean duplicate, TransferRequest t) {
		return new AcceptResult(duplicate, t.getId(), t.getStatus(), t.getFailureCode(), t.getRequestedAt());
	}
}
