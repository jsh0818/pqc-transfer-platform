package pqc.transfer.accept;

import java.time.Instant;
import pqc.transfer.domain.TransferStatus;

/**
 * 접수 결과.
 *
 * @param duplicate  true면 이미 접수된 같은 요청이다(E2001). 나머지 값은 기존 이체의 것이다
 * @param status     지금 상태. 중복 요청이면 그사이 결재가 끝났을 수 있다
 * @param failureCode FAILED일 때만 있는 이유. 중복 요청에서만 나온다(접수 때 기록하지 못하면 저장하지 않는다)
 * @param acceptedAt 처음 접수한 서버 시각
 */
public record AcceptResult(boolean duplicate, long transferId, TransferStatus status, String failureCode,
		Instant acceptedAt) {
}
