package pqc.transfer.repository;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import pqc.transfer.domain.AppUser;
import pqc.transfer.domain.UserRole;

public interface AppUserRepository extends JpaRepository<AppUser, Long> {

	List<AppUser> findByCorporationId(Long corporationId);

	/** SYSTEM 계정 찾기용. 기업당 SYSTEM은 하나뿐이다(DB 부분 유니크 인덱스). 다른 역할에는 여러 명일 수 있어 쓰지 않는다. */
	Optional<AppUser> findByCorporationIdAndRole(Long corporationId, UserRole role);
}
