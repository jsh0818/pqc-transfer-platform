package pqc.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.net.URI;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import pqc.crypto.CryptoMode;
import pqc.crypto.EnvKeyProvider;
import pqc.crypto.InMemoryKeyProvider;
import pqc.crypto.KeyProvider;
import pqc.crypto.Keys;
import pqc.gateway.GatewayProperties.Corporation;

/** 시작할 때 키 설정 확인. 틀린 설정은 요청마다 E1001이 되는 대신 시작 단계에서 막힌다. */
class CorporationDirectoryTest {

    static final String ACME_RSA_PUBLIC = Base64.getEncoder().encodeToString(Fixtures.ACME_RSA.getPublic().getEncoded());

    static GatewayProperties properties(Map<Long, Corporation> corporations) {
        return new GatewayProperties(URI.create("http://transfer-api:8081"), Duration.ofMinutes(5), Duration.ofMinutes(10),
                corporations, null);
    }

    static IllegalStateException refused(Map<Long, Corporation> corporations, KeyProvider keys) {
        return assertThrows(IllegalStateException.class, () -> CorporationDirectory.of(properties(corporations), keys));
    }

    @Test
    void 키가_모두_있으면_기업을_찾는다() {
        CorporationDirectory directory = CorporationDirectory.of(properties(Fixtures.CORPORATIONS), Fixtures.KEYS);
        assertEquals(CryptoMode.HYBRID, directory.find(1002).orElseThrow().floor());
        assertTrue(directory.find(9999).isEmpty());
    }

    @Test
    void 공개키_환경변수가_빠지면_시작하지_않는다() {
        var env = new EnvKeyProvider(Map.of("CRYPTO_KEY_ACME_RSA_ALG", "RSA")); // _PUBLIC 없음
        var e = refused(Map.of(1001L, new Corporation(CryptoMode.LEGACY, Set.of("acme-rsa"))), env);
        assertTrue(e.getMessage().startsWith("기업 1001의 kid acme-rsa의 공개키를 읽을 수 없음"), e.getMessage());
        assertTrue(e.getMessage().contains("CRYPTO_KEY_ACME_RSA_PUBLIC"), e.getMessage());
    }

    @Test
    void kid가_없는_기업이_있으면_시작하지_않는다() {
        var e = refused(Map.of(1001L, new Corporation(CryptoMode.LEGACY, Set.of())), Fixtures.KEYS);
        assertEquals("기업 1001에 서명 키(kid)가 없음", e.getMessage());
    }

    @Test
    void 같은_kid를_두_기업에_넣으면_시작하지_않는다() {
        var e = refused(Map.of(
                1001L, new Corporation(CryptoMode.LEGACY, Set.of("acme-rsa")),
                1002L, new Corporation(CryptoMode.LEGACY, Set.of("acme-rsa"))), Fixtures.KEYS);
        assertEquals("기업 1001의 kid acme-rsa와 기업 1002의 kid acme-rsa가 같은 공개키를 가리킴", e.getMessage());
    }

    static String refusedWith(KeyPair key) {
        return refused(Map.of(1001L, new Corporation(CryptoMode.LEGACY, Set.of("acme-weak"))),
                new InMemoryKeyProvider().put("acme-weak", key)).getMessage();
    }

    /** 약한 키로도 서명과 검증은 되므로, 시작할 때 보지 않으면 그대로 쓰인다(ADR-0001). */
    @Test
    void ADR_0001보다_약한_RSA_서명_키는_시작하지_않는다() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(1024);
        assertEquals("기업 1001의 kid acme-weak의 RSA 키가 2048비트 미만(ADR-0001): 1024비트", refusedWith(rsa.generateKeyPair()));
    }

    /** e=1이면 서명 = 패딩한 해시라 개인키 없이 위조된다. 2048비트여도 막아야 한다(T5). */
    @ParameterizedTest
    @ValueSource(strings = {"1", "3", "65535", "115792089237316195423570985008687907853269984665640564039457584007913129639937"}) // 마지막은 2^256+1
    void 공개_지수가_FIPS_186_5_범위가_아닌_RSA_서명_키는_시작하지_않는다(String exponent) throws Exception {
        BigInteger modulus = ((RSAPublicKey) Fixtures.ACME_RSA.getPublic()).getModulus();
        KeyFactory bc = KeyFactory.getInstance("RSA", new BouncyCastleProvider()); // 게이트웨이처럼 BC로 읽는다. JDK는 e<3을 거부한다
        String base64 = Base64.getEncoder().encodeToString(
                bc.generatePublic(new RSAPublicKeySpec(modulus, new BigInteger(exponent))).getEncoded());
        var env = new EnvKeyProvider(Map.of("CRYPTO_KEY_ACME_RSA_ALG", "RSA", "CRYPTO_KEY_ACME_RSA_PUBLIC", base64));
        var e = refused(Map.of(1001L, new Corporation(CryptoMode.LEGACY, Set.of("acme-rsa"))), env);
        assertTrue(e.getMessage().startsWith("기업 1001의 kid acme-rsa의 RSA 공개 지수가 65537 이상 2^256 미만의 홀수가 아님"),
                e.getMessage());
    }

    /** BC는 읽은 인코딩을 그대로 두므로, 같은 RSA 키를 다른 OID로 넣으면 getEncoded가 달라진다(T5). */
    @ParameterizedTest
    @ValueSource(strings = {"NULL 파라미터 생략", "RSASSA-PSS OID", "공개 지수만 다름"})
    void 인코딩이나_지수가_달라도_같은_RSA_모듈러스를_두_기업에_넣으면_시작하지_않는다(String variant) throws Exception {
        RSAPublicKey acme = (RSAPublicKey) Fixtures.ACME_RSA.getPublic();
        byte[] keyBits = SubjectPublicKeyInfo.getInstance(acme.getEncoded()).getPublicKeyData().getBytes();
        byte[] other = switch (variant) {
            case "NULL 파라미터 생략" -> new SubjectPublicKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption), keyBits).getEncoded();
            case "RSASSA-PSS OID" -> new SubjectPublicKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS), keyBits).getEncoded();
            default -> KeyFactory.getInstance("RSA", new BouncyCastleProvider())
                    .generatePublic(new RSAPublicKeySpec(acme.getModulus(), BigInteger.valueOf(65539))).getEncoded();
        };
        var env = new EnvKeyProvider(Map.of(
                "CRYPTO_KEY_ACME_RSA_ALG", "RSA", "CRYPTO_KEY_ACME_RSA_PUBLIC", ACME_RSA_PUBLIC,
                "CRYPTO_KEY_EVIL_RSA_ALG", "RSA", "CRYPTO_KEY_EVIL_RSA_PUBLIC", Base64.getEncoder().encodeToString(other)));
        var e = refused(Map.of(
                1001L, new Corporation(CryptoMode.LEGACY, Set.of("acme-rsa")),
                2001L, new Corporation(CryptoMode.LEGACY, Set.of("evil-rsa"))), env);
        assertEquals("기업 1001의 kid acme-rsa와 기업 2001의 kid evil-rsa가 같은 공개키를 가리킴", e.getMessage());
    }

    @Test
    void ML_DSA_65가_아닌_ML_DSA_서명_키는_시작하지_않는다() throws Exception {
        KeyPair mlDsa44 = KeyPairGenerator.getInstance("ML-DSA-44", new BouncyCastleProvider()).generateKeyPair();
        assertEquals("기업 1001의 kid acme-weak가 RSA 또는 ML-DSA-65 서명 키가 아님(ADR-0001): ML-DSA-44", refusedWith(mlDsa44));
    }

    @Test
    void 서명_키가_아닌_키는_시작하지_않는다() throws Exception {
        assertTrue(refusedWith(Keys.mlKem()).endsWith("서명 키가 아님(ADR-0001): ML-KEM-768"));
        assertTrue(refusedWith(KeyPairGenerator.getInstance("EC").generateKeyPair()).endsWith("서명 키가 아님(ADR-0001): EC"));
    }

    @Test
    void 환경변수로_읽은_RSA_2048과_ML_DSA_65_키는_통과한다() {
        var b64 = Base64.getEncoder();
        var env = new EnvKeyProvider(Map.of(
                "CRYPTO_KEY_ACME_RSA_ALG", "RSA", "CRYPTO_KEY_ACME_RSA_PUBLIC", ACME_RSA_PUBLIC,
                "CRYPTO_KEY_ACME_MLDSA_ALG", "ML-DSA",
                "CRYPTO_KEY_ACME_MLDSA_PUBLIC", b64.encodeToString(Fixtures.ACME_MLDSA.getPublic().getEncoded())));
        var directory = CorporationDirectory.of(
                properties(Map.of(1001L, new Corporation(CryptoMode.HYBRID, Set.of("acme-rsa", "acme-mldsa")))), env);
        assertTrue(directory.find(1001).isPresent());
    }

    @Test
    void 환경변수_이름이_겹치는_kid는_시작하지_않고_키_값은_메시지에_넣지_않는다() {
        var env = new EnvKeyProvider(Map.of("CRYPTO_KEY_ACME_RSA_ALG", "RSA", "CRYPTO_KEY_ACME_RSA_PUBLIC", ACME_RSA_PUBLIC));
        var e = refused(Map.of(
                1001L, new Corporation(CryptoMode.LEGACY, Set.of("acme-rsa")),
                1002L, new Corporation(CryptoMode.LEGACY, Set.of("ACME.RSA"))), env);
        assertEquals("기업 1001의 kid acme-rsa와 기업 1002의 kid ACME.RSA가 같은 공개키를 가리킴", e.getMessage());
        assertFalse(e.getMessage().contains(ACME_RSA_PUBLIC.substring(0, 40)));
    }
}
