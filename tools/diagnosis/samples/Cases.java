import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.math.BigInteger;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.bouncycastle.crypto.agreement.DHBasicAgreement;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.signers.DSADigestSigner;
import org.bouncycastle.crypto.signers.DSASigner;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

/**
 * 진단 규칙(tools/diagnosis/rules/) 시험용 코드. 메서드 하나에 케이스 하나.
 * 메서드 이름의 case01~case58 번호가 결과 표의 번호와 같다.
 *
 * 자동 시험: tools/diagnosis/run-tests.sh
 * - ruleid 주석(뒤에 규칙 ID를 적음) 바로 아랫줄은 그 규칙에 걸려야 한다.
 * - 이 주석이 없는 줄은 어떤 규칙에도 걸리면 안 된다(안전한 케이스).
 */
public class Cases {

    static final String ALG = "RSA";

    // ---- 정답이어야 하는 것 ----

    // 01: RSA 사용 -> 탐지돼야 함
    void case01() throws Exception {
        // ruleid: rsa-jca
        KeyPairGenerator.getInstance("RSA");
    }

    // 02: 주석 속 RSA -> 안 잡아야 함
    void case02() throws Exception {
        // KeyPairGenerator.getInstance("RSA");
    }

    // 03: 글자만 출력 -> 안 잡아야 함
    void case03() {
        System.out.println("RSA");
    }

    // 04: 변수에 담은 RSA -> 탐지돼야 함
    void case04() throws Exception {
        String a = "RSA";
        // ruleid: rsa-jca
        KeyPairGenerator.getInstance(a);
    }

    // 05: 상수에 담은 RSA -> 탐지돼야 함
    void case05() throws Exception {
        // ruleid: rsa-jca
        KeyPairGenerator.getInstance(ALG);
    }

    // 06: 글자 이어붙이기 -> 탐지돼야 함
    void case06() throws Exception {
        // ruleid: rsa-jca
        KeyPairGenerator.getInstance("R" + "SA");
    }

    // ---- 놓칠 수 있는 것 ----

    // 07: 제공자 이름 추가
    void case07() throws Exception {
        // ruleid: rsa-jca
        KeyPairGenerator.getInstance("RSA", "BC");
    }

    // 08: 소문자
    void case08() throws Exception {
        // ruleid: rsa-jca
        KeyPairGenerator.getInstance("rsa");
    }

    // 09: 패키지 이름까지 전부 적음
    void case09() throws Exception {
        // ruleid: rsa-jca
        java.security.KeyPairGenerator.getInstance("RSA");
    }

    // 10: 설정 파일 값 (설정 파일에 RSA가 적혀 있다고 가정)
    void case10() throws Exception {
        String alg = System.getProperty("crypto.alg");
        // ruleid: dynamic-crypto-alg
        KeyPairGenerator.getInstance(alg);
    }

    // 11: Cipher로 RSA 암호화
    void case11() throws Exception {
        // ruleid: rsa-jca
        Cipher.getInstance("RSA/ECB/PKCS1Padding");
    }

    // 12: Signature로 RSA 서명
    void case12() throws Exception {
        // ruleid: rsa-jca
        Signature.getInstance("SHA256withRSA");
    }

    // 13: KeyFactory로 RSA 키 불러오기
    void case13() throws Exception {
        // ruleid: rsa-jca
        KeyFactory.getInstance("RSA");
    }

    // 14: RSA 서명의 다른 이름
    void case14() throws Exception {
        // ruleid: rsa-jca
        KeyPairGenerator.getInstance("RSASSA-PSS");
    }

    // 15: Bouncy Castle RSA
    void case15() {
        // ruleid: rsa-bouncycastle
        new RSAKeyPairGenerator();
    }

    // 16: 타원곡선 (양자 취약)
    void case16() throws Exception {
        // ruleid: classical-pubkey-jca
        KeyPairGenerator.getInstance("EC");
    }

    // 17: ECDSA 서명 (양자 취약)
    void case17() throws Exception {
        // ruleid: classical-pubkey-jca
        Signature.getInstance("SHA256withECDSA");
    }

    // 18: DSA (양자 취약)
    void case18() throws Exception {
        // ruleid: classical-pubkey-jca
        KeyPairGenerator.getInstance("DSA");
    }

    // 19: DH 키 교환 (양자 취약)
    void case19() throws Exception {
        // ruleid: classical-pubkey-jca
        KeyAgreement.getInstance("DH");
    }

    // 20: ECDH 키 교환 (양자 취약)
    void case20() throws Exception {
        // ruleid: classical-pubkey-jca
        KeyAgreement.getInstance("ECDH");
    }

    // 21: Ed25519 서명 (양자 취약)
    void case21() throws Exception {
        // ruleid: classical-pubkey-jca
        KeyPairGenerator.getInstance("Ed25519");
    }

    // ---- 다시 정답이어야 하는 것 ----

    // 22: 양자내성암호 -> 안 잡아야 함
    void case22() throws Exception {
        KeyPairGenerator.getInstance("ML-DSA-65");
    }

    // 23: 해시 -> 안 잡아야 함
    void case23() throws Exception {
        MessageDigest.getInstance("SHA-256");
    }

    // ---- 이체 전문 규격(v0.2) 기준 게이트웨이 코드 ----

    // 24: 전송 구간 AES-256-GCM -> 안 잡아야 함
    void case24() throws Exception {
        javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
    }

    // 25: ML-KEM 키 교환 -> 안 잡아야 함
    void case25() throws Exception {
        KeyGenerator.getInstance("ML-KEM", "BC");
    }

    // 26: ML-DSA 서명 (제공자 이름 포함) -> 안 잡아야 함
    void case26() throws Exception {
        Signature.getInstance("ML-DSA", "BC");
    }

    // 27: 요청의 alg 값으로 알고리즘 선택 -> 확인 필요(WARNING)
    void case27(String algFromRequest) throws Exception {
        // ruleid: dynamic-crypto-alg
        Signature.getInstance(algFromRequest);
    }

    // 28: HYBRID에서 일부러 쓰는 RSA, 예외 표시 -> 안 잡아야 함
    void case28() throws Exception {
        Signature.getInstance("SHA256withRSA"); // nosemgrep: rsa-jca
    }

    // ---- Bouncy Castle 저수준 API: 타원곡선·DSA·DH (2026-12-05 추가) ----

    // 29: BC 타원곡선 키 생성
    void case29() {
        // ruleid: classical-pubkey-bouncycastle
        new ECKeyPairGenerator();
    }

    // 30: BC ECDSA 서명
    void case30() {
        // ruleid: classical-pubkey-bouncycastle
        new ECDSASigner();
    }

    // 31: BC DSA 서명
    void case31() {
        // ruleid: classical-pubkey-bouncycastle
        new DSASigner();
    }

    // 32: BC ECDH 키 교환
    void case32() {
        // ruleid: classical-pubkey-bouncycastle
        new ECDHBasicAgreement();
    }

    // 33: BC DH 키 교환
    void case33() {
        // ruleid: classical-pubkey-bouncycastle
        new DHBasicAgreement();
    }

    // 34: BC Ed25519 서명
    void case34() {
        // ruleid: classical-pubkey-bouncycastle
        new Ed25519Signer();
    }

    // 35: BC X25519 키 교환
    void case35() {
        // ruleid: classical-pubkey-bouncycastle
        new X25519Agreement();
    }

    // 36: BC DSA 키 생성, 패키지 이름까지 적음
    void case36() {
        // ruleid: classical-pubkey-bouncycastle
        new org.bouncycastle.crypto.generators.DSAKeyPairGenerator();
    }

    // 37: 서명 감싸개(DSADigestSigner) 안의 ECDSA -> 안쪽 ECDSASigner 한 번만 탐지
    void case37() {
        // ruleid: classical-pubkey-bouncycastle
        new DSADigestSigner(new ECDSASigner(), new SHA256Digest());
    }

    // 38: BC ML-DSA 서명 (이름에 DSA가 들어 있음) -> 안 잡아야 함
    void case38() {
        new MLDSASigner();
    }

    // 39: BC 해시 -> 안 잡아야 함
    void case39() {
        new SHA256Digest();
    }

    // ---- Bouncy Castle RSA: 기존 목록에 없던 클래스 ----

    // 40: RSA 서명기
    void case40() {
        // ruleid: rsa-bouncycastle
        new RSADigestSigner(new SHA256Digest());
    }

    // 41: RSA 공개키 값
    void case41(BigInteger n, BigInteger e) {
        // ruleid: rsa-bouncycastle
        new RSAKeyParameters(false, n, e);
    }

    // 42: RSA 개인키 값
    void case42(BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q,
                BigInteger dp, BigInteger dq, BigInteger qinv) {
        // ruleid: rsa-bouncycastle
        new RSAPrivateCrtKeyParameters(n, e, d, p, q, dp, dq, qinv);
    }

    // 43: OAEP 감싸개 안의 RSA 엔진 -> 안쪽 RSAEngine에서 탐지
    void case43() {
        // ruleid: rsa-bouncycastle
        new OAEPEncoding(new RSAEngine());
    }

    // ---- 키 저장소(KeyStore)·X.509 인증서 ----

    // 44: 키 저장소 열기 -> 안의 키 종류를 모름, 확인 필요(WARNING)
    void case44() throws Exception {
        // ruleid: keystore-cert-review
        KeyStore.getInstance("PKCS12");
    }

    // 45: 인증서 읽기 -> 인증서 키 종류를 모름, 확인 필요(WARNING)
    void case45() throws Exception {
        // ruleid: keystore-cert-review
        CertificateFactory.getInstance("X.509");
    }

    // 46: 인증서의 공개키를 RSA 키로 꺼냄
    void case46(X509Certificate cert) {
        // ruleid: classical-key-type
        RSAPublicKey k = (RSAPublicKey) cert.getPublicKey();
    }

    // 47: 키 저장소의 키가 타원곡선인지 확인
    boolean case47(Key key) {
        // ruleid: classical-key-type
        return key instanceof ECPrivateKey;
    }

    // 48: RSA 키 생성 파라미터
    void case48() {
        // ruleid: classical-key-type
        new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
    }

    // 49: 타원곡선 이름 지정
    void case49() {
        // ruleid: classical-key-type
        new ECGenParameterSpec("secp256r1");
    }

    // 50: 인증서·CSR에 RSA로 서명 (Bouncy Castle PKIX)
    void case50() throws Exception {
        // ruleid: rsa-jca
        new JcaContentSignerBuilder("SHA256withRSA");
    }

    // 51: 인증서·CSR에 ECDSA로 서명
    void case51() throws Exception {
        // ruleid: classical-pubkey-jca
        new JcaContentSignerBuilder("SHA256withECDSA");
    }

    // 52: 인증서·CSR에 ML-DSA로 서명 -> 안 잡아야 함
    void case52() throws Exception {
        new JcaContentSignerBuilder("ML-DSA-65");
    }

    // 53: 대칭키 -> 안 잡아야 함
    void case53(byte[] key) {
        new SecretKeySpec(key, "AES");
    }

    // ---- TLS 암호 스위트 ----

    // 54: ECDHE 키 교환 + RSA 인증
    void case54(SSLSocket socket) {
        // ruleid: tls-classical-cipher-suite
        socket.setEnabledCipherSuites(new String[] {"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"});
    }

    // 55: 상수 배열에 따로 적은 스위트 (DHE, RSA 키 교환)
    static final String[] SUITES = {
        // ruleid: tls-classical-cipher-suite
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        // ruleid: tls-classical-cipher-suite
        "TLS_RSA_WITH_AES_128_CBC_SHA",
    };

    // 56: SSLParameters로 지정 (ECDSA 인증)
    void case56(SSLParameters params) {
        // ruleid: tls-classical-cipher-suite
        params.setCipherSuites(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"});
    }

    // 57: TLS 1.3 스위트 (키 교환이 이름에 없음) -> 안 잡아야 함
    void case57(SSLParameters params) {
        params.setCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384"});
    }

    // 58: 스위트 이름을 출력만 함 -> 안 잡아야 함
    void case58() {
        System.out.println("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
    }
}
