package pqc.transfer.web;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.temporal.ChronoUnit;
import pqc.transfer.accept.AcceptResult;
import pqc.transfer.domain.TransferStatus;

/**
 * 이체 응답(openapi.yaml TransferResponse).
 *
 * @param failureCode status가 FAILED일 때만 있다
 * @param processedAt 서버 처리 시각(UTC, 초 단위). 접수에서는 접수 시각이고, 중복 요청에도 처음 접수한 시각을 준다
 */
record TransferResponseBody(
		@JsonProperty("result_code") String resultCode,
		@JsonProperty("message") String message,
		@JsonProperty("transfer_id") long transferId,
		@JsonProperty("status") TransferStatus status,
		@JsonInclude(JsonInclude.Include.NON_NULL) @JsonProperty("failure_code") String failureCode,
		@JsonProperty("processed_at") String processedAt) {

	static TransferResponseBody of(AcceptResult result) {
		return new TransferResponseBody(result.duplicate() ? "E2001" : "0000",
				result.duplicate() ? "이미 접수된 요청입니다" : "이체 요청이 접수되었습니다", result.transferId(), result.status(),
				result.failureCode(), result.acceptedAt().truncatedTo(ChronoUnit.SECONDS).toString());
	}
}
