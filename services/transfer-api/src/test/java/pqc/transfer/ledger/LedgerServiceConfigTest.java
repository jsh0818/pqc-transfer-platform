package pqc.transfer.ledger;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class LedgerServiceConfigTest {

	@ParameterizedTest
	@ValueSource(strings = { "", "99", "9999", "99a", " 999", "９９９" })
	void 은행_코드가_숫자_3자리가_아니면_시작하지_않는다(String code) {
		assertThrows(IllegalStateException.class, () -> new LedgerService(null, code));
	}

	@Test
	void 같은_계좌인지는_은행_코드까지_보고_가린다() {
		LedgerService ledger = new LedgerService(null, "999");
		assertTrue(ledger.isSameAccount("1002345678901", "999", "1002345678901"));
		assertFalse(ledger.isSameAccount("1002345678901", "088", "1002345678901"));
		assertFalse(ledger.isSameAccount("1002345678901", "999", "1002345678902"));
	}
}
