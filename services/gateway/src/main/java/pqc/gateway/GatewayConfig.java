package pqc.gateway;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import pqc.crypto.EnvKeyProvider;
import pqc.crypto.KeyProvider;
import pqc.crypto.Signer;

@Configuration
public class GatewayConfig {

    /** 기업 공개키는 환경변수 CRYPTO_KEY_&lt;KID&gt;_ALG, _PUBLIC으로 넣는다(libs/crypto EnvKeyProvider, T9). */
    @Bean
    KeyProvider keyProvider() {
        return new EnvKeyProvider();
    }

    @Bean
    Signer signer(KeyProvider keys) {
        return new Signer(keys);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    CorporationDirectory corporationDirectory(GatewayProperties properties, KeyProvider keys) {
        return CorporationDirectory.of(properties, keys);
    }

    /** Redis 비밀번호가 없으면 시작하지 않는다(T9). 설정 실수가 요청마다 E9000으로만 보이지 않게 시작 단계에서 막는다. */
    @Bean
    NonceStore nonceStore(StringRedisTemplate redis, @Value("${spring.data.redis.password:}") String redisPassword) {
        requireRedisPassword(redisPassword);
        return NonceStore.redis(redis);
    }

    /** 이체 API로 넘기는 요청의 게이트웨이 서명(ADR-0004, T15). 키 설정이 없거나 틀리면 시작하지 않는다. */
    @Bean
    GatewayHmac gatewayHmac(GatewayProperties properties, Clock clock) {
        return GatewayHmac.of(properties.transferApiHmac(), clock);
    }

    /** 이체 API가 멈춰도 게이트웨이 요청이 무한정 쌓이지 않도록 연결·응답 시간을 제한한다(T12). */
    @Bean
    TransferApiClient transferApiClient(GatewayProperties properties, GatewayHmac hmac) {
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(http);
        factory.setReadTimeout(Duration.ofSeconds(10));
        return TransferApiClient.rest(RestClient.builder()
                .baseUrl(TransferApiClient.baseUrl(properties.transferApiUrl()))
                .requestFactory(factory)
                .build(), hmac);
    }

    @Bean
    RequestVerifier requestVerifier(CorporationDirectory corporations, Signer signer, NonceStore nonces, Clock clock,
            GatewayProperties properties) {
        return new RequestVerifier(corporations, signer, nonces, clock, properties.clockSkew(), properties.nonceTtl());
    }

    /** 오류 메시지에 값을 넣지 않는다(T9). */
    static void requireRedisPassword(String password) {
        if (password == null || password.isBlank()) {
            throw new IllegalStateException("Redis 비밀번호 설정 없음(REDIS_PASSWORD)");
        }
    }
}
