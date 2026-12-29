package pqc.transfer.web;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import pqc.transfer.accept.AcceptCommand;
import pqc.transfer.accept.AcceptResult;
import pqc.transfer.accept.TransferAcceptService;
import pqc.transfer.gateway.GatewayCaller;

/**
 * POST /v1/transfers: 이체 접수. 게이트웨이(F2)만 부르고, 요청은 HMAC 필터(ADR-0004)를 이미 통과했다.
 * 새로 접수하면 201(0000), 같은 요청을 다시 보내면 200(E2001)과 기존 이체를 돌려준다.
 */
@RestController
public class TransferController {

	private static final Logger log = LoggerFactory.getLogger(TransferController.class);

	private final TransferAcceptService accepts;

	public TransferController(TransferAcceptService accepts) {
		this.accepts = accepts;
	}

	@PostMapping(path = "/v1/transfers", consumes = MediaType.APPLICATION_JSON_VALUE,
			produces = MediaType.APPLICATION_JSON_VALUE)
	ResponseEntity<TransferResponseBody> accept(HttpServletRequest request,
			@RequestBody(required = false) byte[] rawBody) {
		GatewayCaller caller = GatewayCaller.of(request);
		TransferRequestBody body = TransferRequestBody.parse(rawBody);
		if (body.corporationId() != caller.corporationId()) {
			throw new InvalidRequestException("corporation_id: 확인된 기업과 다름");
		}

		AcceptResult result = accepts.accept(new AcceptCommand(caller.corporationId(), caller.cryptoMode(),
				caller.requestHash(), body.idempotencyKey(), body.fromAccountNo(), body.toBankCode(), body.toAccountNo(),
				body.amount()));
		log.info("이체 접수: 이체 {}, 기업 {}, 상태 {}, 중복 {}", result.transferId(), caller.corporationId(), result.status(),
				result.duplicate());
		return ResponseEntity.status(result.duplicate() ? HttpStatus.OK : HttpStatus.CREATED)
				.body(TransferResponseBody.of(result));
	}
}
