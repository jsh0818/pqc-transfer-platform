-- V3: 원장 기록(POSTED)에 필요한 은행 내부 계좌, 전표 금액, 실패 이유와 커밋 시점 검사 (ADR-0006, ERD v0.4)
-- 이미 데이터가 있는 DB에서도 돌도록 구조 변경 → 기존 데이터 채우기 → 검사 순서로 한다.
-- 데이터를 넣으면 커밋 때 돌 검사가 쌓이고, 그 테이블에는 ALTER TABLE을 할 수 없어서 구조를 먼저 바꾼다.

-- ===== 1. 은행 내부 계좌 =====
-- 복식부기의 상대 계좌. 고객 잔액은 은행이 갚을 돈이라 늘면 대변(CREDIT), 줄면 차변(DEBIT)이다.
ALTER TABLE account ADD COLUMN kind varchar(10) NOT NULL DEFAULT 'CUSTOMER';
ALTER TABLE account ALTER COLUMN corporation_id DROP NOT NULL;
ALTER TABLE account
    ADD CONSTRAINT ck_account_kind  CHECK (kind IN ('CUSTOMER', 'INTERNAL')),
    -- 내부 계좌만 기업이 없다. 그래서 이체의 출금 계좌(R11 복합 외래키)로도 쓸 수 없다
    ADD CONSTRAINT ck_account_owner CHECK ((kind = 'INTERNAL') = (corporation_id IS NULL)),
    -- 내부 계좌의 balance는 쓰지 않는다. 모든 타 은행 이체가 이 한 행을 고치려고 줄을 서게 된다. 합계는 분개로 구한다
    ADD CONSTRAINT ck_account_internal_balance CHECK (kind <> 'INTERNAL' OR balance = 0);

INSERT INTO account (account_no, kind) VALUES
    ('GL-CLEARING', 'INTERNAL'),   -- 타 은행으로 나갈 돈
    ('GL-OPENING',  'INTERNAL');   -- 처음 잔액의 상대 계좌

-- ===== 2. 전표 금액과 종류 =====
ALTER TABLE journal ADD COLUMN amount bigint;

-- 추가만 허용하는 트리거(R3)가 채우기도 막으므로 이 한 번만 끈다
ALTER TABLE journal DISABLE TRIGGER trg_journal_append_only;
UPDATE journal j
   SET amount = (SELECT SUM(e.amount) FROM ledger_entry e WHERE e.journal_id = j.id AND e.side = 'DEBIT');
ALTER TABLE journal ENABLE TRIGGER trg_journal_append_only;

ALTER TABLE transfer_request ADD CONSTRAINT ux_transfer_id_amount UNIQUE (id, amount);

ALTER TABLE journal
    ALTER COLUMN amount SET NOT NULL,      -- 분개가 없는 전표가 있으면 여기서 멈춘다(잘못된 데이터)
    ALTER COLUMN transfer_id DROP NOT NULL,
    DROP CONSTRAINT ck_journal_kind,
    ADD CONSTRAINT ck_journal_kind    CHECK (kind IN ('TRANSFER', 'REVERSAL', 'OPENING')),
    ADD CONSTRAINT ck_journal_amount  CHECK (amount > 0),
    -- 처음 잔액(OPENING) 전표만 이체가 없다
    ADD CONSTRAINT ck_journal_opening CHECK ((kind = 'OPENING') = (transfer_id IS NULL)),
    -- 전표 금액은 이체 금액과 같다
    ADD CONSTRAINT fk_journal_transfer_amount
        FOREIGN KEY (transfer_id, amount) REFERENCES transfer_request (id, amount);

-- ===== 3. 실패 이유 =====
ALTER TABLE transfer_request ADD COLUMN failure_code varchar(5);
ALTER TABLE transfer_request
    ADD CONSTRAINT ck_transfer_failure_code CHECK (failure_code IN ('E2002', 'E2005', 'E2012')),
    ADD CONSTRAINT ck_transfer_failure      CHECK ((status = 'FAILED') = (failure_code IS NOT NULL));

-- ===== 4. 커밋 시점 검사 =====
-- R2 강화: 차변 합계 = 대변 합계 = 전표 금액. V1은 차변과 대변만 비교해서, 분개가 없는 전표와
-- 확정된 전표에 나중에 같은 금액의 차변·대변을 덧붙이는 것을 막지 못했다.
CREATE OR REPLACE FUNCTION check_journal_balanced() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    target_id      bigint;
    journal_amount bigint;
    debit_sum      bigint;
    credit_sum     bigint;
BEGIN
    IF TG_TABLE_NAME = 'journal' THEN
        target_id := NEW.id;
    ELSE
        target_id := NEW.journal_id;
    END IF;
    SELECT amount INTO journal_amount FROM journal WHERE id = target_id;
    SELECT COALESCE(SUM(amount) FILTER (WHERE side = 'DEBIT'), 0),
           COALESCE(SUM(amount) FILTER (WHERE side = 'CREDIT'), 0)
      INTO debit_sum, credit_sum
      FROM ledger_entry
     WHERE journal_id = target_id;
    IF debit_sum <> journal_amount OR credit_sum <> journal_amount THEN
        RAISE EXCEPTION 'R2 위반: 전표 %의 금액(%), 차변 합계(%), 대변 합계(%)가 다르다',
            target_id, journal_amount, debit_sum, credit_sum
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER trg_journal_balanced
    AFTER INSERT ON journal
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_journal_balanced();

-- R13: POSTED인 이체에는 이체 전표가 있고, POSTED가 아니면 없다.
-- 커밋 때 돌기 때문에 NEW가 아니라 그 시점의 행을 다시 읽는다.
CREATE FUNCTION check_transfer_posted() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    target_id  bigint;
    now_status varchar(20);
BEGIN
    IF TG_TABLE_NAME = 'journal' THEN
        target_id := NEW.transfer_id;
    ELSE
        target_id := NEW.id;
    END IF;
    SELECT status INTO now_status FROM transfer_request WHERE id = target_id;
    IF NOT FOUND THEN
        RETURN NULL;                       -- 이체가 없는 OPENING 전표, 같은 트랜잭션에서 지워진 이체
    END IF;
    IF (now_status = 'POSTED')
       <> EXISTS (SELECT 1 FROM journal WHERE transfer_id = target_id AND kind = 'TRANSFER') THEN
        RAISE EXCEPTION 'R13 위반: 이체 %의 상태(%)와 전표 유무가 맞지 않는다', target_id, now_status
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER trg_transfer_posted
    AFTER INSERT OR UPDATE OF status ON transfer_request
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_transfer_posted();
CREATE CONSTRAINT TRIGGER trg_journal_transfer_posted
    AFTER INSERT ON journal
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_transfer_posted();

-- ===== 5. 기존 데이터 =====
DO $$
DECLARE
    clearing_id bigint;
    opening_id  bigint;
    new_journal bigint;
    reason      varchar(5);
    r           record;
BEGIN
    SELECT id INTO STRICT clearing_id FROM account WHERE account_no = 'GL-CLEARING';
    SELECT id INTO STRICT opening_id  FROM account WHERE account_no = 'GL-OPENING';

    -- 상태와 전표가 이미 어긋나 있으면 멈춘다. 트리거는 앞으로 바뀌는 행만 본다
    SELECT t.id INTO r
      FROM transfer_request t
     WHERE (t.status = 'POSTED') <> EXISTS (SELECT 1 FROM journal j WHERE j.transfer_id = t.id AND j.kind = 'TRANSFER')
     LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'V3 중단: 이체 %의 상태와 전표 유무가 맞지 않는다', r.id;
    END IF;

    -- 처음 잔액: 원장에 근거가 없는 잔액만큼 OPENING 전표를 만든다
    FOR r IN
        SELECT a.id, a.balance - COALESCE(SUM(CASE e.side WHEN 'CREDIT' THEN e.amount ELSE -e.amount END), 0) AS missing
          FROM account a
          LEFT JOIN ledger_entry e ON e.account_id = a.id
         WHERE a.kind = 'CUSTOMER'
         GROUP BY a.id, a.balance
         ORDER BY a.id
    LOOP
        IF r.missing < 0 THEN
            RAISE EXCEPTION 'V3 중단: 계좌 %의 원장 합계가 잔액보다 크다', r.id;
        ELSIF r.missing > 0 THEN
            INSERT INTO journal (kind, amount) VALUES ('OPENING', r.missing) RETURNING id INTO new_journal;
            INSERT INTO ledger_entry (journal_id, account_id, side, amount) VALUES
                (new_journal, opening_id, 'DEBIT', r.missing),
                (new_journal, r.id, 'CREDIT', r.missing);
        END IF;
    END LOOP;

    -- V2까지는 승인이 끝난 이체가 APPROVED에서 멈췄다. 이제 기록은 접수·승인과 함께 하므로, 남겨 두면
    -- 아무도 처리하지 않는다. 접수 순서대로 여기서 마무리한다. 그때는 우리 은행 코드가 없어 모두 타 은행 이체다.
    FOR r IN
        SELECT id, from_account_id, amount FROM transfer_request WHERE status = 'APPROVED' ORDER BY id
    LOOP
        SELECT CASE WHEN a.status <> 'ACTIVE' THEN 'E2005' WHEN a.balance < r.amount THEN 'E2002' END
          INTO reason FROM account a WHERE a.id = r.from_account_id;
        IF reason IS NOT NULL THEN
            UPDATE transfer_request SET status = 'FAILED', failure_code = reason WHERE id = r.id;
        ELSE
            INSERT INTO journal (transfer_id, kind, amount) VALUES (r.id, 'TRANSFER', r.amount)
                RETURNING id INTO new_journal;
            INSERT INTO ledger_entry (journal_id, account_id, side, amount) VALUES
                (new_journal, r.from_account_id, 'DEBIT', r.amount),
                (new_journal, clearing_id, 'CREDIT', r.amount);
            UPDATE account SET balance = balance - r.amount WHERE id = r.from_account_id;
            UPDATE transfer_request SET status = 'POSTED' WHERE id = r.id;
        END IF;
    END LOOP;
END
$$;

-- 방금 만든 전표의 검사를 커밋까지 미루지 않고 지금 한다
SET CONSTRAINTS ALL IMMEDIATE;
