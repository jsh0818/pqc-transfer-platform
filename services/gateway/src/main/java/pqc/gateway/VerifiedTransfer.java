package pqc.gateway;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import pqc.crypto.CryptoMode;

/**
 * 검증을 통과한 이체 요청. 이체 API로 넘길 내용이다.
 *
 * @param corporationId 서명으로 확인된 기업
 * @param mode          요청에 쓴 암호 모드(transfer_request.crypto_mode_used)
 * @param transferBody  transfer 객체를 JCS로 정규화한 UTF-8 바이트(이체 API로 넘기는 본문)
 * @param requestHash   transferBody의 SHA-256(hex). transfer_request.request_hash. 같은 이체를 재시도하면 같은 값
 */
public record VerifiedTransfer(long corporationId, CryptoMode mode, byte[] transferBody, String requestHash) {

    public VerifiedTransfer {
        transferBody = transferBody.clone();
    }

    @Override
    public byte[] transferBody() {
        return transferBody.clone();
    }

    /** 본문을 문자열로(시험과 확인용). */
    public String transferJson() {
        return new String(transferBody, StandardCharsets.UTF_8);
    }

    // 배열은 기본 equals가 내용이 아니라 참조를 비교하므로 직접 정한다
    @Override
    public boolean equals(Object o) {
        return o instanceof VerifiedTransfer v && corporationId == v.corporationId && mode == v.mode
                && Arrays.equals(transferBody, v.transferBody) && requestHash.equals(v.requestHash);
    }

    @Override
    public int hashCode() {
        return Objects.hash(corporationId, mode, Arrays.hashCode(transferBody), requestHash);
    }

    /** 로그에 본문(이체 내용)이 찍히지 않게 해시만 보인다. */
    @Override
    public String toString() {
        return "VerifiedTransfer[corporationId=" + corporationId + ", mode=" + mode + ", requestHash=" + requestHash + "]";
    }
}
