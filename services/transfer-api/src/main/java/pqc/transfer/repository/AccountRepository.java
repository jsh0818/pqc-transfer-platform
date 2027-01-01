package pqc.transfer.repository;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import pqc.transfer.domain.Account;

public interface AccountRepository extends JpaRepository<Account, Long> {

	/** 없는 계좌와 다른 기업의 계좌를 쿼리 하나로 똑같이 "없음"으로 만든다(응답·시간 차이로 남의 계좌가 드러나지 않게). */
	Optional<Account> findByAccountNoAndCorporationId(String accountNo, Long corporationId);
}
