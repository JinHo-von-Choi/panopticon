"""EVE 수집의 경보 알림 생략과 eve_records 관찰 시각 인덱스.

EVE 콘솔은 저장한 경보를 같은 프로세스 안에서 바로 방송한다. 행마다 보내던
pg_notify는 받는 쪽이 없어 커밋마다 알림 대기열만 채웠다. 트리거는 남겨 두고,
트랜잭션이 netwatcher.event_notify를 off로 두면 알림을 보내지 않는다. 분리
콘솔(native)이 받는 센서의 경보 알림은 그대로다.

토폴로지와 관측 패널은 eve_records를 관찰 시각 구간으로 읽는다. 인덱스가 없으면
매번 보존 중인 기록 전체를 순차로 읽는다.
"""

from alembic import op

revision = "045_eve_notify_observed_index"
down_revision = "044_drop_legacy_users"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE OR REPLACE FUNCTION notify_committed_event() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF pg_catalog.current_setting('netwatcher.event_notify', true) IS DISTINCT FROM 'off' THEN
                PERFORM pg_catalog.pg_notify('nw_events_' || pg_catalog.md5(TG_TABLE_SCHEMA),
                    pg_catalog.json_build_object('id',NEW.id,'timestamp',NEW.timestamp)::text);
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute("CREATE INDEX IF NOT EXISTS idx_eve_records_observed ON eve_records(observed_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS idx_eve_records_observed")
    op.execute("""
        CREATE OR REPLACE FUNCTION notify_committed_event() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM pg_catalog.pg_notify('nw_events_' || pg_catalog.md5(TG_TABLE_SCHEMA),
                pg_catalog.json_build_object('id',NEW.id,'timestamp',NEW.timestamp)::text);
            RETURN NEW;
        END;
        $$
    """)
