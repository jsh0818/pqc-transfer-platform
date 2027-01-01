package pqc.gateway;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import pqc.crypto.CryptoMode;

/**
 * 이체 API로 넘기는 요청에 붙이는 게이트웨이 서명(ADR-0004, 위협 T15).
 * 이체 API(8081)에 닿는 다른 서비스가 X-Pqc-* 헤더를 꾸며 기업 서명 검증을 건너뛰지 못하게 한다.
 * 이체 API는 같은 키로 다시 계산해 비교하고, 받은 본문의 SHA-256이 X-Pqc-Request-Hash와 같은지도 본다. 틀리면 401.
 * <pre>
 * X-Pqc-Gateway-Timestamp: 서명한 시각(유닉스 초)
 * X-Pqc-Gateway-Signature: v1=&lt;키 ID&gt;:&lt;HMAC-SHA256 소문자 hex&gt;
 *
 * 서명 대상: 아래 일곱 줄을 LF로 이은 UTF-8 문자열(마지막 줄 뒤에는 줄바꿈 없음)
 *   PQC-GW-HMAC-SHA256
 *   HTTP 메서드                  POST
 *   경로(쿼리 문자열 없음)        /v1/transfers
 *   X-Pqc-Corporation-Id 값
 *   X-Pqc-Crypto-Mode 값
 *   X-Pqc-Request-Hash 값
 *   X-Pqc-Gateway-Timestamp 값
 * </pre>
 * 줄에 들어가는 값은 숫자, 모드 이름, hex, 고정 경로라 줄바꿈이 섞일 수 없다.
 */
public final class GatewayHmac {

    static final String TIMESTAMP_HEADER = "X-Pqc-Gateway-Timestamp";
    static final String SIGNATURE_HEADER = "X-Pqc-Gateway-Signature";
    static final String FORMAT = "PQC-GW-HMAC-SHA256";
    static final int MIN_KEY_BYTES = 32;
    /** 헤더(v1=키ID:hex)와 이체 API의 키 목록(키ID:base64, 쉼표 구분)의 구분자가 키 ID에 섞이지 않게 한다. */
    static final Pattern KID = Pattern.compile("[a-z0-9-]{1,32}");

    private final String kid;
    private final SecretKeySpec key;
    private final Clock clock;

    GatewayHmac(String kid, byte[] key, Clock clock) {
        if (kid == null || !KID.matcher(kid).matches()) {
            throw new IllegalStateException("게이트웨이 HMAC 키 ID 형식 오류(영문 소문자, 숫자, -로 1~32자)");
        }
        if (key == null || key.length < MIN_KEY_BYTES) {
            throw new IllegalStateException("게이트웨이 HMAC 키는 " + MIN_KEY_BYTES + "바이트 이상이어야 함");
        }
        this.kid = kid;
        this.key = new SecretKeySpec(key, "HmacSHA256");
        this.clock = clock;
    }

    /**
     * 설정으로 만든다. 설정이 없거나 틀리면 게이트웨이가 시작하지 않는다
     * (키 실수가 요청마다 이체 API의 401로만 보이면 위조와 구별되지 않는다). 오류 메시지에 키를 넣지 않는다(T9).
     */
    static GatewayHmac of(GatewayProperties.TransferApiHmac config, Clock clock) {
        if (config == null || blank(config.kid()) || blank(config.key())) {
            throw new IllegalStateException(
                    "게이트웨이 HMAC 설정 없음(GATEWAY_TRANSFER_API_HMAC_KID, GATEWAY_TRANSFER_API_HMAC_KEY)");
        }
        byte[] key;
        try {
            key = Base64.getDecoder().decode(config.key());
        } catch (IllegalArgumentException e) {
            // 원인 메시지에 키의 글자가 들어 있어 붙이지 않는다
            throw new IllegalStateException("게이트웨이 HMAC 키가 base64가 아님");
        }
        return new GatewayHmac(config.kid(), key, clock);
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }

    /** 이체 API로 보낼 두 헤더 값. */
    record Headers(String timestamp, String signature) {
    }

    /** 지금 시각으로 서명한다. */
    Headers sign(String method, String path, VerifiedTransfer transfer) {
        long timestamp = clock.instant().getEpochSecond();
        return new Headers(Long.toString(timestamp),
                signature(method, path, transfer.corporationId(), transfer.mode(), transfer.requestHash(), timestamp));
    }

    /** X-Pqc-Gateway-Signature 값. */
    String signature(String method, String path, long corporationId, CryptoMode mode, String requestHash, long timestamp) {
        byte[] input = signingInput(method, path, corporationId, mode, requestHash, timestamp)
                .getBytes(StandardCharsets.UTF_8);
        try {
            Mac mac = Mac.getInstance("HmacSHA256"); // Mac은 여러 스레드가 같이 쓸 수 없어 요청마다 만든다
            mac.init(key);
            return "v1=" + kid + ":" + HexFormat.of().formatHex(mac.doFinal(input));
        } catch (GeneralSecurityException e) {
            throw new GatewayException(ResultCode.E9000, "게이트웨이 HMAC 계산 실패", e);
        }
    }

    static String signingInput(String method, String path, long corporationId, CryptoMode mode, String requestHash,
            long timestamp) {
        return String.join("\n", FORMAT, method, path, Long.toString(corporationId), mode.name(), requestHash,
                Long.toString(timestamp));
    }

    /** 키는 보이지 않는다(T9). */
    @Override
    public String toString() {
        return "GatewayHmac[kid=" + kid + "]";
    }
}
