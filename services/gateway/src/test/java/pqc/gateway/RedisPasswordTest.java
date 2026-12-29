package pqc.gateway;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mock.env.MockEnvironment;

/** Redis 비밀번호가 없으면 게이트웨이가 시작하지 않는다(T9). */
class RedisPasswordTest {

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "  "})
    void 비밀번호가_없거나_비어_있으면_시작하지_않는다(String password) {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> new GatewayConfig().nonceStore(redis, password));
        assertEquals("Redis 비밀번호 설정 없음(REDIS_PASSWORD)", e.getMessage());
    }

    @Test
    void 비밀번호가_있으면_시작한다() {
        assertDoesNotThrow(() -> new GatewayConfig().nonceStore(mock(StringRedisTemplate.class), "unused-in-test"));
    }

    /**
     * 기본값이 없으면 Redis 연결에는 "${REDIS_PASSWORD}" 글자가 그대로 비밀번호로 들어가고(이 확인이 없을 때는 그대로 시작했다),
     * 시작 확인은 "설정 없음"이 아니라 자리 표시자를 풀 수 없다는 다른 오류로 멈춘다.
     */
    @Test
    void 환경변수가_없으면_application_yaml의_비밀번호는_빈_값이다() throws Exception {
        MockEnvironment env = new MockEnvironment(); // 시스템 환경변수가 없는 환경
        new YamlPropertySourceLoader().load("application.yaml", new ClassPathResource("application.yaml"))
                .forEach(env.getPropertySources()::addLast);
        assertEquals("", env.getProperty("spring.data.redis.password"));
    }
}
