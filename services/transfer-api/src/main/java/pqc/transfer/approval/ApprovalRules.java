package pqc.transfer.approval;

import java.util.List;
import pqc.transfer.domain.ApprovalPolicy;

/** DB 없이 시험할 수 있는 순수 규칙. 이체 접수(W3) 때 필요 승인 수를 정하는 데 쓰고, 결과는 이체 행에 저장한다. */
public final class ApprovalRules {

	/** 해당하는 구간이 없을 때의 승인 수. 정책을 빠뜨린 기업의 고액 이체가 결재 없이 나가지 않게 한다(ADR-0005). */
	static final int DEFAULT_REQUIRED_APPROVALS = 1;

	private ApprovalRules() {
	}

	/**
	 * 금액에 해당하는 필요한 승인 수. "이 금액 이상이면" 구간 중 amountFrom이 가장 큰 것을 쓴다.
	 * 해당하는 구간이 없으면 {@value #DEFAULT_REQUIRED_APPROVALS}이다. 승인 없이 보내려면 0명 구간을 정책에 직접 넣어야 한다.
	 */
	public static int requiredApprovals(List<ApprovalPolicy> tiers, long amount) {
		long bestFrom = -1;
		int required = DEFAULT_REQUIRED_APPROVALS;
		for (ApprovalPolicy tier : tiers) {
			if (tier.getAmountFrom() <= amount && tier.getAmountFrom() > bestFrom) {
				bestFrom = tier.getAmountFrom();
				required = tier.getRequiredApprovals();
			}
		}
		return required;
	}
}
