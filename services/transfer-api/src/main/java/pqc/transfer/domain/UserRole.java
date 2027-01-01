package pqc.transfer.domain;

/** SYSTEM: 기업마다 하나 있는 시스템 계정. 게이트웨이로 들어온 이체의 작성자이고 결재는 못 한다(ADR-0003). */
public enum UserRole {
	MAKER, CHECKER, ADMIN, SYSTEM
}
