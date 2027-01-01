package pqc.transfer.gateway;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;

/** 게이트웨이 HMAC 필터 등록(ADR-0004). 키는 환경변수 PQC_GATEWAY_HMAC_KEYS로만 넣는다(application.yaml). */
@Configuration
public class GatewayAuthConfig {

	private static final Logger log = LoggerFactory.getLogger(GatewayAuthConfig.class);

	@Bean
	Clock clock() {
		return Clock.systemUTC();
	}

	@Bean
	GatewayHmacKeys gatewayHmacKeys(@Value("${pqc.gateway.hmac-keys:}") String config) {
		GatewayHmacKeys keys = GatewayHmacKeys.parse(config);
		if (keys.isEmpty()) {
			log.warn("게이트웨이 HMAC 키가 없다(PQC_GATEWAY_HMAC_KEYS). 결재·상태 확인 외의 요청은 모두 401이 된다");
		}
		else {
			log.info("게이트웨이 HMAC 키 ID: {}", keys.kids());
		}
		return keys;
	}

	@Bean
	FilterRegistrationBean<GatewayAuthFilter> gatewayAuthFilter(GatewayHmacKeys keys, Clock clock) {
		FilterRegistrationBean<GatewayAuthFilter> registration = new FilterRegistrationBean<>(
				new GatewayAuthFilter(new GatewayRequestVerifier(keys, clock)));
		registration.addUrlPatterns("/*");
		// 본문을 읽는 다른 필터(폼 본문 필터 등)보다 먼저 돈다
		registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
		return registration;
	}
}
