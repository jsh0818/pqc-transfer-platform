package pqc.transfer.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "transfer_request")
public class TransferRequest {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	// 상태(status)와 실패 이유(failure_code) 외의 열은 접수 뒤 바꾸지 않는다(R12, DB 트리거로도 막는다). 그래서 updatable = false다.

	/** 이체의 기업. 멱등성 키는 이 기업 안에서 유일하다(R1). 출금 계좌·작성자도 이 기업 소속이어야 한다(R11). */
	@Column(name = "corporation_id", nullable = false, updatable = false)
	private Long corporationId;

	@Column(name = "idempotency_key", nullable = false, updatable = false)
	private String idempotencyKey;

	@Column(name = "from_account_id", nullable = false, updatable = false)
	private Long fromAccountId;

	@Column(name = "to_bank_code", nullable = false, updatable = false)
	private String toBankCode;

	@Column(name = "to_account_no", nullable = false, updatable = false)
	private String toAccountNo;

	/** 원 단위 정수. */
	@Column(name = "amount", nullable = false, updatable = false)
	private long amount;

	@Enumerated(EnumType.STRING)
	@Column(name = "status", nullable = false)
	private TransferStatus status;

	/** 접수 시점에 정책으로 정한 필요 승인 수. 정책이 나중에 바뀌어도 이 값은 그대로다. 승인 대기면 1 이상. */
	@Column(name = "required_approvals", nullable = false, updatable = false)
	private int requiredApprovals;

	/** 작성자. 게이트웨이로 들어온 이체는 기업의 SYSTEM 계정이다(ADR-0003). */
	@Column(name = "maker_user_id", nullable = false, updatable = false)
	private Long makerUserId;

	@Column(name = "request_hash", nullable = false, updatable = false)
	private String requestHash;

	@Column(name = "crypto_mode_used", nullable = false, updatable = false)
	private String cryptoModeUsed;

	/**
	 * 서버가 접수한 시각. 전문의 transfer.requested_at(기업이 요청을 만든 시각)과 이름은 같지만 다른 값이다.
	 * 전문의 값은 따로 저장하지 않고 request_hash에만 들어간다(message-spec 2-2).
	 */
	@Column(name = "requested_at", nullable = false, updatable = false)
	private Instant requestedAt = Instant.now();

	/** 기록하지 못한 이유(E2002, E2005, E2012). FAILED일 때만 있다(DB CHECK). */
	@Column(name = "failure_code")
	private String failureCode;

	protected TransferRequest() {
	}

	public TransferRequest(Long corporationId, String idempotencyKey, Long fromAccountId, String toBankCode,
			String toAccountNo, long amount, TransferStatus status, int requiredApprovals, Long makerUserId,
			String requestHash, String cryptoModeUsed) {
		this.corporationId = corporationId;
		this.idempotencyKey = idempotencyKey;
		this.fromAccountId = fromAccountId;
		this.toBankCode = toBankCode;
		this.toAccountNo = toAccountNo;
		this.amount = amount;
		this.status = status;
		this.requiredApprovals = requiredApprovals;
		this.makerUserId = makerUserId;
		this.requestHash = requestHash;
		this.cryptoModeUsed = cryptoModeUsed;
	}

	/** 승인 대기 중인 이체를 승인 완료로 바꾼다. 다른 상태에서는 부를 수 없다. */
	public void approve() {
		requirePending();
		this.status = TransferStatus.APPROVED;
	}

	/** 승인 대기 중인 이체를 거절로 바꾼다. 다른 상태에서는 부를 수 없다. */
	public void reject() {
		requirePending();
		this.status = TransferStatus.REJECTED;
	}

	/** 승인된 이체를 원장에 기록했다. 전표와 같은 트랜잭션에서만 부른다(R13, 커밋 때 DB가 확인한다). */
	public void post() {
		requireApproved();
		this.status = TransferStatus.POSTED;
	}

	/** 승인됐지만 원장에 기록할 수 없다. 끝난 상태라 다시 보내려면 새 idempotency_key를 쓴다. */
	public void fail(String failureCode) {
		requireApproved();
		this.status = TransferStatus.FAILED;
		this.failureCode = failureCode;
	}

	private void requireApproved() {
		if (status != TransferStatus.APPROVED) {
			throw new IllegalStateException("승인된 상태가 아니다: " + status);
		}
	}

	private void requirePending() {
		if (status != TransferStatus.PENDING_APPROVAL) {
			throw new IllegalStateException("승인 대기 상태가 아니다: " + status);
		}
	}

	public Long getId() {
		return id;
	}

	public Long getCorporationId() {
		return corporationId;
	}

	public Long getFromAccountId() {
		return fromAccountId;
	}

	public String getToBankCode() {
		return toBankCode;
	}

	public String getToAccountNo() {
		return toAccountNo;
	}

	public long getAmount() {
		return amount;
	}

	public TransferStatus getStatus() {
		return status;
	}

	public String getFailureCode() {
		return failureCode;
	}

	public int getRequiredApprovals() {
		return requiredApprovals;
	}

	public Long getMakerUserId() {
		return makerUserId;
	}

	public String getRequestHash() {
		return requestHash;
	}

	public String getCryptoModeUsed() {
		return cryptoModeUsed;
	}

	public Instant getRequestedAt() {
		return requestedAt;
	}
}
