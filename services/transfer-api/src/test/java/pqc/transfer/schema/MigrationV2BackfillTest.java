package pqc.transfer.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/**
 * 이미 데이터가 있는 V1 DB에 V2를 적용해도 기존 행이 제대로 채워지는지 확인한다.
 * 앱이 쓰는 스키마(public)는 시작할 때 이미 V2까지 적용되어 있으므로, 시험용 스키마를 따로 만들어
 * V1까지만 적용 → V1 형태로 데이터 넣기 → V2 적용 순서로 재현한다. 끝나면 스키마를 지운다.
 * 연결 풀(Hikari)을 쓰면 다른 시험의 연결에 영향이 갈 수 있어 이 시험만의 연결을 쓴다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest
class MigrationV2BackfillTest {

	static final String SCHEMA = "v2_backfill_" + System.nanoTime();

	@Value("${spring.datasource.url}")
	String url;
	@Value("${spring.datasource.username}")
	String username;
	@Value("${spring.datasource.password}")
	String password;

	DriverManagerDataSource ownDataSource() {
		return new DriverManagerDataSource(url, username, password);
	}

	Flyway flyway(String target) {
		var config = Flyway.configure().dataSource(ownDataSource()).schemas(SCHEMA)
				.locations("classpath:db/migration");
		if (target != null) {
			config.target(target);
		}
		return config.load();
	}

	@AfterEach
	void 정리() {
		new JdbcTemplate(ownDataSource()).execute("DROP SCHEMA IF EXISTS " + SCHEMA + " CASCADE");
	}

	@Test
	void 기존_이체에_기업_ID와_필요_승인_수가_채워지고_기존_기업에_SYSTEM_계정이_생긴다() {
		flyway("1").migrate();

		// 이 연결은 search_path를 바꾸지 않으므로 테이블 이름에 스키마를 붙인다
		JdbcTemplate jdbc = new JdbcTemplate(ownDataSource());
		String s = SCHEMA + ".";
		// ID를 직접 지정하면 자동 번호가 올라가지 않아 V2가 SYSTEM 계정을 만들 때 겹친다. 그래서 RETURNING으로 받는다.
		long corpA = insert(jdbc, "corporation (name, biz_reg_no, crypto_mode, crypto_floor) "
				+ "VALUES ('A', '1', 'LEGACY', 'LEGACY')");
		long corpB = insert(jdbc, "corporation (name, biz_reg_no, crypto_mode, crypto_floor) "
				+ "VALUES ('B', '2', 'LEGACY', 'LEGACY')");
		long makerA = insert(jdbc, "app_user (corporation_id, login_id, role) VALUES (" + corpA + ", 'ma', 'MAKER')");
		long makerB = insert(jdbc, "app_user (corporation_id, login_id, role) VALUES (" + corpB + ", 'mb', 'MAKER')");
		long accountA = insert(jdbc, "account (corporation_id, account_no, balance) VALUES (" + corpA + ", '111', 100)");
		long accountB = insert(jdbc, "account (corporation_id, account_no, balance) VALUES (" + corpB + ", '222', 100)");
		// 기업 A: 1천만 원 이상 승인 2명, 그 아래는 0명. 기업 B: 정책 없음
		jdbc.execute("INSERT INTO " + s + "approval_policy (corporation_id, amount_from, required_approvals) "
				+ "VALUES (" + corpA + ", 10000000, 2), (" + corpA + ", 0, 0)");
		String cols = "transfer_request (idempotency_key, from_account_id, to_bank_code, to_account_no, amount, "
				+ "status, maker_user_id, request_hash, crypto_mode_used) VALUES ";
		insert(jdbc, cols + "('K1', " + accountA + ", '088', '1', 15000000, 'PENDING_APPROVAL', " + makerA
				+ ", 'h', 'LEGACY')"); // 구간 2명
		insert(jdbc, cols + "('K2', " + accountA + ", '088', '1', 5000, 'PENDING_APPROVAL', " + makerA
				+ ", 'h', 'LEGACY')"); // 구간 0명이지만 승인 대기 → 1명
		insert(jdbc, cols + "('K3', " + accountA + ", '088', '1', 5000, 'APPROVED', " + makerA
				+ ", 'h', 'LEGACY')"); // 0명
		insert(jdbc, cols + "('K4', " + accountB + ", '088', '1', 5000, 'APPROVED', " + makerB
				+ ", 'h', 'LEGACY')"); // 정책 없음 → 0명

		flyway(null).migrate();

		List<Map<String, Object>> rows = jdbc.queryForList("SELECT idempotency_key, corporation_id, "
				+ "required_approvals FROM " + s + "transfer_request ORDER BY idempotency_key");
		assertEquals(List.of(row("K1", corpA, 2), row("K2", corpA, 1), row("K3", corpA, 0), row("K4", corpB, 0)),
				rows);

		assertEquals(List.of(corpA, corpB), jdbc.queryForList(
				"SELECT corporation_id FROM " + s + "app_user WHERE role = 'SYSTEM' ORDER BY corporation_id",
				Long.class));
	}

	static long insert(JdbcTemplate jdbc, String intoValues) {
		return jdbc.queryForObject("INSERT INTO " + SCHEMA + "." + intoValues + " RETURNING id", Long.class);
	}

	static Map<String, Object> row(String key, long corporationId, int required) {
		return Map.of("idempotency_key", key, "corporation_id", corporationId, "required_approvals", required);
	}
}
