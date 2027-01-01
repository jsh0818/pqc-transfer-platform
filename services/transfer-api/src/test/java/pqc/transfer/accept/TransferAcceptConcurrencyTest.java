package pqc.transfer.accept;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.domain.Account;
import pqc.transfer.domain.Corporation;
import pqc.transfer.repository.AccountRepository;
import pqc.transfer.repository.CorporationRepository;

/**
 * 같은 멱등성 키가 동시에 올 때(위협 T4). 트랜잭션으로 감싸면 요청끼리 부딪히지 않으므로 실제로 커밋하고, 끝나면 직접 지운다.
 * 동시 1,000건 부하 시험은 W4에 따로 한다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest
class TransferAcceptConcurrencyTest {

	/** DB 연결 풀(기본 10)보다 많게 둬서, 연결을 기다리는 요청이 섞여도 결과가 같은지 본다. */
	static final int REQUESTS = 24;

	@Autowired
	TransferAcceptService service;
	@Autowired
	CorporationRepository corporations;
	@Autowired
	AccountRepository accounts;
	@Autowired
	JdbcTemplate jdbc;
	@Autowired
	TransactionTemplate tx;

	long corpId;
	String accountNo;

	@BeforeEach
	void 준비() {
		String unique = Long.toString(System.nanoTime());
		accountNo = unique.length() > 16 ? unique.substring(unique.length() - 16) : "0".repeat(Math.max(0, 10 - unique.length())) + unique;
		corpId = corporations.save(new Corporation("접수동시성" + unique, unique, "LEGACY", "LEGACY")).getId();
		accounts.save(new Account(corpId, accountNo, 1_000_000_000L));
	}

	@AfterEach
	void 정리() {
		for (String table : List.of("transfer_request", "account", "app_user")) { // 기업을 만들면 SYSTEM 사용자도 생긴다
			jdbc.update("DELETE FROM " + table + " WHERE corporation_id = ?", corpId);
		}
		jdbc.update("DELETE FROM corporation WHERE id = ?", corpId);
	}

	AcceptCommand command(String hash, long amount) {
		return new AcceptCommand(corpId, "LEGACY", hash, "CONCURRENT-1", accountNo, "088", "1109876543210", amount);
	}

	long rows() {
		return jdbc.queryForObject("SELECT count(*) FROM transfer_request WHERE corporation_id = ?", Long.class, corpId);
	}

	@Test
	void 같은_요청이_동시에_와도_한_건만_접수되고_나머지는_같은_이체를_받는다() throws Exception {
		List<Object> results = runTogether(i -> service.accept(command("same-hash", 1_000)));

		List<AcceptResult> ok = results.stream().filter(AcceptResult.class::isInstance).map(AcceptResult.class::cast).toList();
		assertEquals(REQUESTS, ok.size(), "모두 성공해야 한다: " + results);
		assertEquals(1, ok.stream().filter(r -> !r.duplicate()).count());
		assertEquals(1, ok.stream().map(AcceptResult::transferId).distinct().count());
		assertEquals(1, ok.stream().map(AcceptResult::acceptedAt).distinct().count());
		assertEquals(1, rows());
	}

	@Test
	void 같은_키에_서로_다른_내용이_동시에_오면_하나만_접수되고_나머지는_E2011() throws Exception {
		List<Object> results = runTogether(i -> service.accept(command("hash-" + i, 1_000 + i)));

		assertEquals(1, results.stream().filter(AcceptResult.class::isInstance).count(), "접수는 한 번: " + results);
		assertEquals(REQUESTS - 1, results.stream().filter(AcceptException.class::isInstance)
				.filter(e -> ((AcceptException) e).getErrorCode() == ErrorCode.KEY_REUSED).count(), "나머지는 E2011: " + results);
		assertEquals(1, rows());
	}

	/** 앞 요청이 저장만 하고 커밋 전인 순간에 재시도가 온다. 재시도는 기다렸다가, 앞이 롤백하면 자기가 접수한다. */
	@Test
	void 앞_요청이_롤백되면_기다리던_재시도가_새로_접수한다() throws Exception {
		ExecutorService pool = Executors.newSingleThreadExecutor();
		try {
			Future<AcceptResult> retry = tx.execute(status -> {
				service.accept(command("same-hash", 1_000));
				Future<AcceptResult> waiting = pool.submit(() -> service.accept(command("same-hash", 1_000)));
				waitUntilBlocked();
				status.setRollbackOnly();
				return waiting;
			});
			assertEquals(false, retry.get(30, TimeUnit.SECONDS).duplicate());
			assertEquals(1, rows());
		}
		finally {
			pool.shutdownNow();
		}
	}

	/** 재시도가 정말 잠금을 기다리는지 DB에 물어본다(시간으로 짐작하지 않는다). */
	private void waitUntilBlocked() {
		for (int i = 0; i < 200; i++) {
			Long blocked = jdbc.queryForObject("""
					SELECT count(*) FROM pg_stat_activity
					 WHERE pg_backend_pid() = ANY (pg_blocking_pids(pid))""", Long.class);
			if (blocked > 0) {
				return;
			}
			try {
				Thread.sleep(50);
			}
			catch (InterruptedException e) {
				throw new IllegalStateException(e);
			}
		}
		throw new AssertionError("재시도가 잠금을 기다리지 않음");
	}

	interface Task {
		AcceptResult run(int index);
	}

	private static List<Object> runTogether(Task task) throws Exception {
		ExecutorService pool = Executors.newFixedThreadPool(REQUESTS);
		try {
			CyclicBarrier barrier = new CyclicBarrier(REQUESTS);
			List<Future<Object>> futures = new ArrayList<>();
			for (int i = 0; i < REQUESTS; i++) {
				int index = i;
				Callable<Object> call = () -> {
					barrier.await(10, TimeUnit.SECONDS);
					try {
						return task.run(index);
					}
					catch (AcceptException e) {
						return e;
					}
				};
				futures.add(pool.submit(call));
			}
			List<Object> results = new ArrayList<>();
			for (Future<Object> f : futures) {
				results.add(f.get(30, TimeUnit.SECONDS));
			}
			return results;
		}
		finally {
			pool.shutdownNow();
		}
	}
}
