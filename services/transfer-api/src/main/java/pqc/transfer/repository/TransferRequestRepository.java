package pqc.transfer.repository;

import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import pqc.transfer.domain.TransferRequest;

public interface TransferRequestRepository extends JpaRepository<TransferRequest, Long> {

	/** 멱등성 키는 기업 안에서 유일하다(R1). 기업 ID 없이 찾으면 다른 기업의 이체가 나올 수 있다. */
	Optional<TransferRequest> findByCorporationIdAndIdempotencyKey(Long corporationId, String idempotencyKey);

	/**
	 * 같은 기업·같은 키의 이체가 없을 때만 넣는다. 넣었으면 1, 이미 있으면 0.
	 *
	 * 같은 키가 동시에 오면 나중 요청은 앞 트랜잭션이 끝날 때까지 여기서 기다린다. 앞이 커밋하면 0, 롤백하면 이쪽이 넣는다.
	 * save()로 넣고 유니크 위반을 잡는 방식은 PostgreSQL이 트랜잭션을 통째로 무효로 만들어, 기존 이체를 다시 읽을 수 없다.
	 */
	@Modifying
	@Query(nativeQuery = true, value = """
			INSERT INTO transfer_request (corporation_id, idempotency_key, from_account_id, to_bank_code, to_account_no,
			                              amount, status, required_approvals, maker_user_id, request_hash,
			                              crypto_mode_used, requested_at)
			VALUES (:corporationId, :idempotencyKey, :fromAccountId, :toBankCode, :toAccountNo,
			        :amount, :status, :requiredApprovals, :makerUserId, :requestHash,
			        :cryptoMode, :requestedAt)
			ON CONFLICT (corporation_id, idempotency_key) DO NOTHING
			""")
	int insertIfAbsent(@Param("corporationId") long corporationId, @Param("idempotencyKey") String idempotencyKey,
			@Param("fromAccountId") long fromAccountId, @Param("toBankCode") String toBankCode,
			@Param("toAccountNo") String toAccountNo, @Param("amount") long amount, @Param("status") String status,
			@Param("requiredApprovals") int requiredApprovals, @Param("makerUserId") long makerUserId,
			@Param("requestHash") String requestHash, @Param("cryptoMode") String cryptoMode,
			@Param("requestedAt") Instant requestedAt);

	/** 이체 행을 잠그고(SELECT ... FOR UPDATE) 읽는다. 결재가 동시에 들어와도 한 번에 하나씩 처리된다. */
	@Lock(LockModeType.PESSIMISTIC_WRITE)
	@Query("select t from TransferRequest t where t.id = :id")
	Optional<TransferRequest> findByIdForUpdate(@Param("id") Long id);
}
