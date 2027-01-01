package pqc.transfer.web;

import com.fasterxml.jackson.annotation.JsonProperty;

/** 오류 응답(openapi.yaml ErrorResponse). transfer_id는 싣지 않는다(접수 전 실패와 결재 오류에만 쓴다). */
public record ErrorBody(
		@JsonProperty("result_code") String resultCode,
		@JsonProperty("message") String message) {
}
