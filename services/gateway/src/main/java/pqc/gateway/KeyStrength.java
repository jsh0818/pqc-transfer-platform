package pqc.gateway;

import java.math.BigInteger;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;

/**
 * ADR-0001 키 강도 기준. 시작할 때 키 설정을 확인하는 곳이 이 기준 하나를 함께 쓴다.
 * 약한 키로도 서명과 검증은 되므로, 따로 보지 않으면 약한 키가 그대로 쓰인다.
 */
final class KeyStrength {

    static final int MIN_RSA_BITS = 2048;
    /** RSA 공개 지수는 2^16 &lt; e &lt; 2^256인 홀수(FIPS 186-5). e=1이면 개인키 없이 서명을 만들 수 있다. */
    static final BigInteger MIN_RSA_EXPONENT = BigInteger.valueOf(65537);
    static final BigInteger MAX_RSA_EXPONENT = BigInteger.ONE.shiftLeft(256);
    static final String ML_DSA_PARAMETER_SET = "ML-DSA-65";

    private KeyStrength() {
    }

    /**
     * 서명 키가 RSA(2048비트 이상, 공개 지수 FIPS 186-5 범위) 또는 ML-DSA-65인지 확인한다. 아니면 IllegalStateException.
     * 오류 메시지에는 owner, 알고리즘 이름, 비트 수, 공개 지수(공개값)만 넣는다(T9).
     */
    static void requireSigningKey(String owner, PublicKey key) {
        if (key instanceof RSAPublicKey rsa) {
            if (rsa.getModulus().bitLength() < MIN_RSA_BITS) {
                throw new IllegalStateException(owner + "의 RSA 키가 " + MIN_RSA_BITS + "비트 미만(ADR-0001): "
                        + rsa.getModulus().bitLength() + "비트");
            }
            BigInteger e = rsa.getPublicExponent();
            if (e.compareTo(MIN_RSA_EXPONENT) < 0 || e.compareTo(MAX_RSA_EXPONENT) >= 0 || !e.testBit(0)) {
                // 공개 지수는 공개값이라 메시지에 넣어도 된다. 너무 길면 비트 수만 넣는다
                throw new IllegalStateException(owner + "의 RSA 공개 지수가 65537 이상 2^256 미만의 홀수가 아님(FIPS 186-5): "
                        + (e.bitLength() <= 64 ? e.toString() : e.bitLength() + "비트"));
            }
        } else if (!ML_DSA_PARAMETER_SET.equals(key.getAlgorithm())) {
            throw new IllegalStateException(owner + "가 RSA 또는 " + ML_DSA_PARAMETER_SET + " 서명 키가 아님(ADR-0001): "
                    + key.getAlgorithm());
        }
    }
}
