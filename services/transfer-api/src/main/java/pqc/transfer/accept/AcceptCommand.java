package pqc.transfer.accept;

/**
 * 접수할 이체. 형식 확인이 끝난 값이다.
 *
 * @param corporationId 게이트웨이가 확인한 기업(본문의 값과 같음이 확인됨)
 * @param cryptoMode    요청에 쓴 암호 모드
 * @param requestHash   transfer 본문의 SHA-256(hex). 같은 키로 온 요청이 정상 재시도인지 가린다
 * @param amount        원 단위 정수
 */
public record AcceptCommand(long corporationId, String cryptoMode, String requestHash, String idempotencyKey,
		String fromAccountNo, String toBankCode, String toAccountNo, long amount) {

	/** 로그에 계좌·금액이 찍히지 않게 한다. */
	@Override
	public String toString() {
		return "AcceptCommand[corporationId=" + corporationId + ", requestHash=" + requestHash + "]";
	}
}
