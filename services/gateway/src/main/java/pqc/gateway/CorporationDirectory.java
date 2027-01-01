package pqc.gateway;

import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import pqc.crypto.CryptoException;
import pqc.crypto.KeyProvider;
import pqc.gateway.GatewayProperties.Corporation;

/**
 * 기업의 최저 모드와 서명 키(kid) 목록을 찾는다.
 * 지금은 설정에서 읽는다. 정책 변경(T13)이 바로 반영되어야 하면 이체 API 조회로 구현을 바꾼다.
 */
public interface CorporationDirectory {

    Optional<Corporation> find(long corporationId);

    /**
     * 설정의 기업 목록. 시작할 때 키 설정을 확인하고, 틀리면 시작하지 않는다.
     * 그러지 않으면 설정 실수가 요청마다 E1001(서명 실패)로만 보여 공격 시도와 구별되지 않는다.
     * <ul>
     * <li>모든 기업에 kid가 1개 이상 있고, 모든 kid의 공개키를 읽을 수 있어야 한다</li>
     * <li>서로 다른 kid가 같은 공개키를 가리키면 안 된다. 같은 kid를 두 기업에 넣거나, 환경변수 이름이 겹치는 kid
     *     (EnvKeyProvider는 대소문자와 '-', '.', '_'를 구분하지 않음. 예: acme-rsa와 ACME.RSA)를 쓰면
     *     한 기업의 키로 다른 기업 요청을 서명할 수 있게 된다. RSA는 인코딩(OID, NULL 파라미터)이 달라도 모듈러스가 같으면
     *     같은 키로 본다(BC는 읽은 인코딩을 그대로 두므로 getEncoded 비교만으로는 빠져나간다)</li>
     * <li>서명 키는 ADR-0001 강도여야 한다(RSA 2048비트 이상, ML-DSA-65). 약한 키로도 서명과 검증은 되므로
     *     따로 보지 않으면 약한 키가 그대로 쓰인다. ML-KEM 같은 서명 키가 아닌 키도 막는다. 기준은 KeyStrength에 있다</li>
     * <li>RSA 공개 지수는 FIPS 186-5 범위여야 한다. 비트 수가 충분해도 e=1이면 누구나 그 기업의 서명을 만들 수 있다(T5)</li>
     * </ul>
     * 오류 메시지에는 기업 ID, kid, 환경변수 이름만 넣고 키 값은 넣지 않는다(T9).
     */
    static CorporationDirectory of(GatewayProperties properties, KeyProvider keys) {
        Map<String, String> owners = new HashMap<>();
        new TreeMap<>(properties.corporations()).forEach((id, corporation) -> {
            if (corporation.kids().isEmpty()) {
                throw new IllegalStateException("기업 " + id + "에 서명 키(kid)가 없음");
            }
            corporation.kids().stream().sorted().forEach(kid -> {
                String owner = "기업 " + id + "의 kid " + kid;
                PublicKey key;
                try {
                    key = keys.publicKey(kid);
                } catch (CryptoException e) {
                    throw new IllegalStateException(owner + "의 공개키를 읽을 수 없음: " + e.getMessage(), e);
                }
                KeyStrength.requireSigningKey(owner, key);
                String other = owners.putIfAbsent(identity(key), owner);
                if (other != null) {
                    throw new IllegalStateException(other + "와 " + owner + "가 같은 공개키를 가리킴");
                }
            });
        });
        return id -> Optional.ofNullable(properties.corporations().get(id));
    }

    /**
     * 같은 키인지 비교할 값. RSA는 모듈러스만 본다. 모듈러스가 같으면 그 소인수분해(개인키)를 가진 쪽이
     * 공개 지수와 상관없이 두 키의 서명을 모두 만들 수 있다. ML-DSA는 BC가 인코딩을 한 형태로 맞춘다.
     */
    private static String identity(PublicKey key) {
        return key instanceof RSAPublicKey rsa
                ? "RSA:" + rsa.getModulus().toString(16)
                : key.getAlgorithm() + ":" + Base64.getEncoder().encodeToString(key.getEncoded());
    }
}
