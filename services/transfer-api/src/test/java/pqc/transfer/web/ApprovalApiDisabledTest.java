package pqc.transfer.web;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import pqc.transfer.approval.ApprovalService;

/**
 * 임시 신원 헤더(X-Dev-User-Id)는 설정(pqc.dev-auth.enabled)을 켜야만 열린다. 기본은 꺼짐이라
 * W7(JWT)이 늦어져도 헤더만으로 결재할 수 있는 API가 배포에 열린 채 남지 않는다.
 */
@WebMvcTest(ApprovalController.class)
class ApprovalApiDisabledTest {

	@Autowired
	MockMvc mvc;

	@MockitoBean
	ApprovalService service;

	@Test
	void 설정이_없으면_결재_API가_열리지_않는다() throws Exception {
		mvc.perform(post("/v1/transfers/52001/approvals")
				.header(ApprovalController.DEV_USER_HEADER, "7")
				.contentType(MediaType.APPLICATION_JSON)
				.content("{\"decision\":\"APPROVED\"}"))
				.andExpect(status().isNotFound());
		verify(service, never()).decide(anyLong(), anyLong(), any(), any());
	}
}
