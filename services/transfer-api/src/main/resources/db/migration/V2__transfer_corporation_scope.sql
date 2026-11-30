-- V2: 이체를 기업 단위로 묶고, 접수 시점의 필요 승인 수와 기업별 시스템 계정(SYSTEM)을 둔다.
-- ERD v0.3, ADR-0002(멱등성 키 범위), ADR-0003(게이트웨이 접수 이체의 작성자 SYSTEM).
-- 이미 데이터가 있는 DB에서도 돌도록 컬럼 추가 → 기존 행 채우기 → NOT NULL·제약 순서로 한다.

-- ===== 1. 복합 외래키의 대상: (id, corporation_id) =====
-- id만으로도 유일하지만, 복합 외래키는 대상 열 묶음에 유니크 제약이 있어야 걸 수 있다.
ALTER TABLE account  ADD CONSTRAINT ux_account_id_corporation  UNIQUE (id, corporation_id);
ALTER TABLE app_user ADD CONSTRAINT ux_app_user_id_corporation UNIQUE (id, corporation_id);

-- ===== 2. 이체에 기업 ID =====
ALTER TABLE transfer_request ADD COLUMN corporation_id bigint;

UPDATE transfer_request t
   SET corporation_id = a.corporation_id
  FROM account a
 WHERE a.id = t.from_account_id;

ALTER TABLE transfer_request ALTER COLUMN corporation_id SET NOT NULL;

-- R11: 출금 계좌와 작성자는 이체의 기업 소속이어야 한다. 서비스 검증이 빠져도 DB가 막는다.
-- 기존 데이터에 작성자가 다른 기업 소속인 이체가 있으면 여기서 실패한다(잘못된 데이터라 멈추는 것이 맞다).
ALTER TABLE transfer_request
    ADD CONSTRAINT fk_transfer_account_corporation
        FOREIGN KEY (from_account_id, corporation_id) REFERENCES account (id, corporation_id),
    ADD CONSTRAINT fk_transfer_maker_corporation
        FOREIGN KEY (maker_user_id, corporation_id) REFERENCES app_user (id, corporation_id);

-- R1 변경: 멱등성 키는 기업 안에서 유일하다(전문 규격 3장). 전체 유일이면 다른 기업과 키가 겹쳐
-- 정상 요청이 거절되고, 중복 응답(E2001 + 기존 결과)으로 다른 기업의 이체 결과가 보일 수 있다.
ALTER TABLE transfer_request DROP CONSTRAINT ux_transfer_idempotency;
ALTER TABLE transfer_request ADD CONSTRAINT ux_transfer_idempotency UNIQUE (corporation_id, idempotency_key);

-- ===== 3. 접수 시점의 필요 승인 수 =====
-- 결재 엔진은 이 값을 쓴다. 정책(approval_policy)이 나중에 바뀌어도 이미 접수된 이체의 기준은 바뀌지 않는다.
ALTER TABLE transfer_request ADD COLUMN required_approvals int;

-- 기존 행은 지금의 정책으로 채운다(V1까지는 결재할 때마다 정책을 읽었으므로 같은 결과다).
-- 구간 고르기는 ApprovalRules.requiredApprovals와 같다: amount_from <= 금액 중 가장 큰 구간, 없으면 0.
UPDATE transfer_request t
   SET required_approvals = COALESCE((
           SELECT p.required_approvals
             FROM approval_policy p
            WHERE p.corporation_id = t.corporation_id
              AND p.amount_from <= t.amount
            ORDER BY p.amount_from DESC
            LIMIT 1), 0);
-- V1 결재 엔진은 승인 대기 이체에 최소 1명을 요구했다. 같은 동작을 값으로 옮긴다.
UPDATE transfer_request SET required_approvals = 1
 WHERE status = 'PENDING_APPROVAL' AND required_approvals < 1;

ALTER TABLE transfer_request
    ALTER COLUMN required_approvals SET NOT NULL,
    ADD CONSTRAINT ck_transfer_required CHECK (required_approvals >= 0),
    -- 승인 대기인데 필요 승인 수가 0이면 영원히 대기하거나 아무도 안 보고 승인된다
    ADD CONSTRAINT ck_transfer_pending_needs_approval
        CHECK (status <> 'PENDING_APPROVAL' OR required_approvals >= 1);

-- ===== 4. R12: 접수 뒤에는 상태만 바뀐다 =====
-- 결재가 끝난 뒤 금액·계좌·필요 승인 수를 바꾸면 결재가 의미 없어진다. 서비스 실수도 DB가 막는다.
CREATE FUNCTION forbid_transfer_core_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.corporation_id, NEW.idempotency_key, NEW.from_account_id, NEW.to_bank_code, NEW.to_account_no,
        NEW.amount, NEW.maker_user_id, NEW.request_hash, NEW.crypto_mode_used, NEW.required_approvals,
        NEW.requested_at)
       IS DISTINCT FROM
       (OLD.corporation_id, OLD.idempotency_key, OLD.from_account_id, OLD.to_bank_code, OLD.to_account_no,
        OLD.amount, OLD.maker_user_id, OLD.request_hash, OLD.crypto_mode_used, OLD.required_approvals,
        OLD.requested_at) THEN
        RAISE EXCEPTION 'R12 위반: 이체 %는 상태 외의 값을 바꿀 수 없다', OLD.id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER trg_transfer_core_immutable
    BEFORE UPDATE ON transfer_request
    FOR EACH ROW EXECUTE FUNCTION forbid_transfer_core_update();

-- ===== 5. 기업별 시스템 계정(SYSTEM) =====
-- 게이트웨이로 들어온 이체는 ERP 안에서 결재를 마친 기업 시스템이 보낸 것이라 우리 DB의 사람 사용자가 없다.
-- 그 이체의 작성자(maker_user_id)로 기업마다 하나 있는 SYSTEM 계정을 쓴다(ADR-0003).
-- SYSTEM은 결재할 수 없다(결재 엔진은 CHECKER만 허용).
ALTER TABLE app_user DROP CONSTRAINT ck_app_user_role;
ALTER TABLE app_user ADD CONSTRAINT ck_app_user_role CHECK (role IN ('MAKER', 'CHECKER', 'ADMIN', 'SYSTEM'));

-- 기업당 SYSTEM은 하나뿐이다
CREATE UNIQUE INDEX ux_app_user_one_system ON app_user (corporation_id) WHERE role = 'SYSTEM';

-- 기존 기업에 SYSTEM 계정을 만든다. login_id의 '#'는 사람 계정 아이디와 겹치지 않게 하려는 표시다.
INSERT INTO app_user (corporation_id, login_id, role)
SELECT id, 'SYSTEM#' || id, 'SYSTEM' FROM corporation;

-- 새 기업이 생기면 SYSTEM 계정도 같은 트랜잭션에서 만든다. 앱이 처음 이체를 받을 때 만들면
-- 동시 요청끼리 겹칠 수 있어서, 기업이 있으면 SYSTEM도 반드시 있도록 DB가 보장한다.
CREATE FUNCTION create_system_user() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO app_user (corporation_id, login_id, role) VALUES (NEW.id, 'SYSTEM#' || NEW.id, 'SYSTEM');
    RETURN NULL;
END
$$;

CREATE TRIGGER trg_corporation_system_user
    AFTER INSERT ON corporation
    FOR EACH ROW EXECUTE FUNCTION create_system_user();
