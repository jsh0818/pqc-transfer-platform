package pqc.transfer.ledger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.concurrent.Callable;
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
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import pqc.transfer.accept.AcceptCommand;
import pqc.transfer.accept.AcceptException;
import pqc.transfer.accept.AcceptResult;
import pqc.transfer.accept.TransferAcceptService;
import pqc.transfer.approval.ApprovalResult;
import pqc.transfer.approval.ApprovalService;
import pqc.transfer.approval.ErrorCode;
import pqc.transfer.domain.AppUser;
import pqc.transfer.domain.ApprovalPolicy;
import pqc.transfer.domain.Corporation;
import pqc.transfer.domain.Decision;
import pqc.transfer.domain.TransferStatus;
import pqc.transfer.domain.UserRole;
import pqc.transfer.repository.AppUserRepository;
import pqc.transfer.repository.ApprovalPolicyRepository;
import pqc.transfer.repository.CorporationRepository;

/**
 * 같은 계좌에 이체가 몰릴 때 중복 출금, 음수 잔액, 교착이 없는지(ADR-0006 5번, 위협 T4·T8). 실제로 커밋하고 직접 지운다.
 * 예상한 거부(AcceptException) 말고 다른 예외(교착 포함)가 나면 시험이 실패한다. 동시 1,000건 부하 시험은 W4에 따로 한다.
 */
@EnabledIfEnvironmentVariable(named = "POSTGRES_PASSWORD", matches = ".+")
@SpringBootTest(properties = "pqc.bank-code=999")
@Import(LedgerTestData.class)
class LedgerConcurrencyTest {

	static final int THREADS = 16; // DB 연결 풀(기본 10)보다 많다
	static final String OTHER_ACCOUNT = "1109876543210";

	@Autowired
	TransferAcceptService accepts;
	@Autowired
	ApprovalService approvals;
	@Autowired
	LedgerTestData data;
	@Autowired
	CorporationRepository corporations;
	@Autowired
	AppUserRepository users;
	@Autowired
	ApprovalPolicyRepository policies;
	@Autowired
	JdbcTemplate jdbc;

	long corpId;
	String aNo;
	String bNo;

	@BeforeEach
	void 준비() {
		String unique = String.format("%015d", System.nanoTime() % 1_000_000_000_000_000L);
		aNo = "1" + unique;
		bNo = "2" + unique;
		corpId = corporations.save(new Corporation("원장동시성" + unique, "C" + unique, "LEGACY", "LEGACY")).getId();
		policies.save(new ApprovalPolicy(corpId, 0, 0));
		policies.save(new ApprovalPolicy(corpId, 1_000, 1));
	}

	@AfterEach
	void 정리() {
		data.deleteCorporation(corpId);
	}

	AcceptResult accept(String key, String fromNo, String bank, String toNo, long amount) {
		return accepts.accept(new AcceptCommand(corpId, "LEGACY", "hash-" + key, key, fromNo, bank, toNo, amount));
	}

	long count(String status) {
		return jdbc.queryForObject("SELECT count(*) FROM transfer_request WHERE corporation_id = ? AND status = ?",
				Long.class, corpId, status);
	}

	@Test
	void 중복_요청을_섞어도_키마다_한_번만_출금된다() throws Exception {
		long a = data.openAccount(corpId, aNo, 1_000_000);
		List<Callable<Object>> tasks = new ArrayList<>();
		for (int key = 0; key < 100; key++) {
			String name = "MIXED-" + key;
			for (int copy = 0; copy < 3; copy++) {
				tasks.add(() -> accept(name, aNo, "088", OTHER_ACCOUNT, 7));
			}
		}
		List<Object> results = runAll(tasks);
		assertEquals(300, results.stream().filter(AcceptResult.class::isInstance).count());
		assertEquals(100, results.stream().filter(r -> !((AcceptResult) r).duplicate()).count());
		assertTrue(results.stream().allMatch(r -> ((AcceptResult) r).status() == TransferStatus.POSTED));
		assertEquals(1_000_000 - 700, data.balance(a));
		assertEquals(0, data.mismatchedAccounts(corpId));
	}

	/** 잔액을 저장보다 먼저 보면, 앞 요청이 돈을 빼 간 뒤의 재시도가 E2001이 아니라 E2002를 받는다. */
	@Test
	void 잔액이_한_번만_보낼_만큼이어도_같은_키의_동시_요청은_모두_같은_이체를_받는다() throws Exception {
		long a = data.openAccount(corpId, aNo, 500);
		List<Object> results = runAll(Collections.nCopies(THREADS, () -> accept("ONCE-0001", aNo, "088", OTHER_ACCOUNT, 500)));
		assertEquals(THREADS, results.stream().filter(AcceptResult.class::isInstance).count(), "모두 성공해야 한다: " + results);
		assertEquals(0, data.balance(a));
		assertEquals(1, count("POSTED"));
	}

	@Test
	void 잔액보다_많은_이체가_동시에_오면_잔액만큼만_나가고_나머지는_E2002() throws Exception {
		long a = data.openAccount(corpId, aNo, 5 * 900 + 899);
		List<Callable<Object>> tasks = new ArrayList<>();
		for (int i = 0; i < 40; i++) {
			String key = "LIMIT-" + i;
			tasks.add(() -> accept(key, aNo, "088", OTHER_ACCOUNT, 900));
		}
		List<Object> results = runAll(tasks);
		assertEquals(5, results.stream().filter(AcceptResult.class::isInstance).count());
		assertEquals(35, results.stream().filter(r -> r == ErrorCode.INSUFFICIENT_BALANCE).count());
		assertEquals(899, data.balance(a));
		assertEquals(5, count("POSTED"));
		assertEquals(0, data.mismatchedAccounts(corpId));
	}

	@Test
	void 두_계좌가_서로에게_보내며_타_은행으로도_보내도_교착이_없고_원장과_잔액이_맞는다() throws Exception {
		long a = data.openAccount(corpId, aNo, 100_000);
		long b = data.openAccount(corpId, bNo, 100_000);
		List<Callable<Object>> tasks = new ArrayList<>();
		for (int i = 0; i < 100; i++) {
			String n = Integer.toString(i);
			tasks.add(() -> accept("A-TO-B-" + n, aNo, "999", bNo, 3));
			tasks.add(() -> accept("B-TO-A-" + n, bNo, "999", aNo, 5));
			tasks.add(() -> accept("A-TO-X-" + n, aNo, "088", OTHER_ACCOUNT, 11));
			tasks.add(() -> accept("B-TO-X-" + n, bNo, "088", OTHER_ACCOUNT, 13));
		}
		List<Object> results = runAll(tasks);
		assertEquals(400, results.stream().filter(AcceptResult.class::isInstance).count());
		assertEquals(100_000 - 300 + 500 - 1_100, data.balance(a));
		assertEquals(100_000 + 300 - 500 - 1_300, data.balance(b));
		assertEquals(0, data.mismatchedAccounts(corpId));
	}

	@Test
	void 잔액보다_많은_승인이_동시에_와도_잔액만큼만_POSTED이고_나머지는_FAILED() throws Exception {
		long a = data.openAccount(corpId, aNo, 3_500);
		long checker = users.save(new AppUser(corpId, "cc" + aNo, UserRole.CHECKER)).getId();
		List<Callable<Object>> tasks = new ArrayList<>();
		for (int i = 0; i < 12; i++) {
			long id = accept("APPROVE-" + i, aNo, "088", OTHER_ACCOUNT, 1_000).transferId();
			tasks.add(() -> approvals.decide(id, checker, Decision.APPROVED, null));
		}
		List<Object> results = runAll(tasks);
		assertEquals(3, results.stream().filter(r -> ((ApprovalResult) r).status() == TransferStatus.POSTED).count());
		assertEquals(3, count("POSTED"));
		assertEquals(9, count("FAILED"));
		assertEquals(500, data.balance(a));
		assertEquals(0, data.mismatchedAccounts(corpId));
	}

	/** 섞어서 동시에 돌린다. 접수 거부는 오류 코드로 바꿔 모으고, 다른 예외는 그대로 던져 시험을 실패시킨다. */
	private static List<Object> runAll(List<Callable<Object>> tasks) throws Exception {
		List<Callable<Object>> shuffled = new ArrayList<>(tasks);
		Collections.shuffle(shuffled, new Random(1));
		ExecutorService pool = Executors.newFixedThreadPool(THREADS);
		try {
			List<Future<Object>> futures = new ArrayList<>();
			for (Callable<Object> task : shuffled) {
				futures.add(pool.submit(() -> {
					try {
						return task.call();
					}
					catch (AcceptException e) {
						return e.getErrorCode();
					}
				}));
			}
			List<Object> results = new ArrayList<>();
			for (Future<Object> future : futures) {
				results.add(future.get(60, TimeUnit.SECONDS));
			}
			return results;
		}
		finally {
			pool.shutdownNow();
		}
	}
}
