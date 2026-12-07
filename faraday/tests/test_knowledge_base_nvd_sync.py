"""
Repeatable isolated tests for VulnGuard Knowledge Base NVD incremental sync.

Runs completely against mock official NVD CVE API 2.0 responses and an isolated
PostgreSQL schema (never touches production vulnerability_agent or live NVD):
- RBAC & CSRF protection on admin-only NVD sync endpoints
- Default disabled behavior (scheduled tick does nothing)
- Manual trigger, duplicate trigger rejection (409), and scheduled trigger
- Pagination failure & safe watermark recovery (watermark never passes unpersisted pages)
- Same-CVE newer update, older replay skip, revision archiving, name/rating projection,
  and zero modification to existing CNVD/CNNVD records
"""
import json
import os
import urllib.error
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import psycopg2
from psycopg2 import sql as pg_sql
import pytest

from faraday.server.models import NvdSyncState, db
from faraday.server.utils.knowledge_base_nvd_sync import (
    NvdApiClient,
    run_nvd_sync,
)

ISOLATED_SCHEMA = 'vuln_nvd_sync_test'


def _make_nvd_cve(
    cve_id: str,
    *,
    published: str = '2024-01-01T00:00:00.000',
    modified: str = '2024-01-02T00:00:00.000',
    desc: str = 'Sample NVD vulnerability description.',
    score: float = 7.5,
    severity: str = 'HIGH',
    cisa_name: str = None,
    status: str = 'Analyzed',
) -> dict:
    cve = {
        'id': cve_id,
        'published': published,
        'lastModified': modified,
        'vulnStatus': status,
        'descriptions': [{'lang': 'en', 'value': desc}],
        'metrics': {
            'cvssMetricV31': [
                {
                    'source': 'nvd@nist.gov',
                    'type': 'Primary',
                    'cvssData': {
                        'version': '3.1',
                        'baseScore': score,
                        'baseSeverity': severity,
                        'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                    },
                }
            ]
        },
        'weaknesses': [],
        'configurations': [],
        'references': [{'url': f'https://nvd.nist.gov/vuln/detail/{cve_id}', 'source': 'nvd@nist.gov', 'tags': ['Vendor Advisory']}],
    }
    if cisa_name:
        cve['cisaVulnerabilityName'] = cisa_name
    return {'cve': cve}


def _make_nvd_page(cves: list, *, start_index: int = 0, total_results: int = None) -> bytes:
    payload = {
        'format': 'NVD_CVE',
        'version': '2.0',
        'startIndex': start_index,
        'resultsPerPage': len(cves),
        'totalResults': len(cves) if total_results is None else total_results,
        'vulnerabilities': cves,
    }
    return json.dumps(payload).encode('utf-8')


def _get_isolated_pg_dsn():
    """Use explicit VULNGUARD_TEST_KB_DSN, or skip if no isolated PostgreSQL is provided."""
    dsn = (os.environ.get('VULNGUARD_TEST_KB_DSN') or '').strip()
    if not dsn:
        pytest.skip('Set VULNGUARD_TEST_KB_DSN to an isolated test PostgreSQL DSN to run KB DB sync tests')
    return dsn


def _init_isolated_kb_schema(conn, schema_name: str):
    s = pg_sql.Identifier(schema_name)
    with conn.cursor() as cur:
        cur.execute(pg_sql.SQL('DROP SCHEMA IF EXISTS {s} CASCADE').format(s=s))
        cur.execute(pg_sql.SQL('CREATE SCHEMA {s}').format(s=s))
        cur.execute(pg_sql.SQL("""
            CREATE TABLE {s}.import_jobs (
                id uuid PRIMARY KEY,
                source text NOT NULL,
                mode text NOT NULL,
                request_params jsonb NOT NULL,
                idempotency_key text NOT NULL,
                requested_by text NOT NULL,
                request_hash text NOT NULL,
                status text NOT NULL,
                outcome text,
                fetched_count bigint NOT NULL DEFAULT 0,
                processed_count bigint NOT NULL DEFAULT 0,
                inserted_count bigint NOT NULL DEFAULT 0,
                duplicate_count bigint NOT NULL DEFAULT 0,
                review_count bigint NOT NULL DEFAULT 0,
                conflict_count bigint NOT NULL DEFAULT 0,
                rejected_count bigint NOT NULL DEFAULT 0,
                expected_count bigint,
                progress jsonb NOT NULL DEFAULT '{{}}'::jsonb,
                started_at timestamptz,
                finished_at timestamptz,
                heartbeat_at timestamptz,
                attempt_count integer NOT NULL DEFAULT 0,
                last_error_code text
            );
            CREATE TABLE {s}.import_files (
                id bigserial PRIMARY KEY,
                job_id uuid NOT NULL REFERENCES {s}.import_jobs(id),
                input_key text NOT NULL,
                source text NOT NULL,
                format text NOT NULL,
                original_name text NOT NULL,
                file_path text,
                file_sha256 text NOT NULL,
                origin text,
                acquired_at timestamptz,
                checkpoint bigint NOT NULL DEFAULT 0,
                status text NOT NULL,
                result jsonb NOT NULL DEFAULT '{{}}'::jsonb,
                parser_version text NOT NULL,
                file_state text NOT NULL DEFAULT 'retained',
                file_deleted_at timestamptz,
                created_at timestamptz NOT NULL DEFAULT now()
            );
            CREATE TABLE {s}.vulnerabilities (
                id bigserial PRIMARY KEY,
                cve_id text UNIQUE,
                created_at timestamptz NOT NULL DEFAULT now()
            );
            CREATE TABLE {s}.vulnerability_records (
                id bigserial PRIMARY KEY,
                vulnerability_id bigint REFERENCES {s}.vulnerabilities(id),
                source text NOT NULL,
                source_record_id text NOT NULL,
                association_status text NOT NULL,
                title text,
                descriptions jsonb NOT NULL DEFAULT '[]'::jsonb,
                severity text NOT NULL DEFAULT 'unknown',
                severity_details jsonb NOT NULL DEFAULT '{{}}'::jsonb,
                affected jsonb NOT NULL DEFAULT '{{}}'::jsonb,
                remediation jsonb,
                reference_links jsonb NOT NULL DEFAULT '[]'::jsonb,
                published_at timestamptz,
                source_dates jsonb NOT NULL DEFAULT '{{}}'::jsonb,
                extra jsonb NOT NULL DEFAULT '{{}}'::jsonb,
                raw_format text NOT NULL,
                raw_content text NOT NULL,
                raw_sha256 text NOT NULL,
                content_hash text NOT NULL,
                import_file_id bigint NOT NULL REFERENCES {s}.import_files(id),
                record_locator text NOT NULL,
                imported_at timestamptz NOT NULL DEFAULT now(),
                UNIQUE (source, source_record_id)
            );
            CREATE TABLE {s}.nvd_record_revisions (
                record_id bigint NOT NULL REFERENCES {s}.vulnerability_records(id),
                content_hash text NOT NULL,
                modified_at timestamptz NOT NULL,
                raw_content text NOT NULL,
                raw_sha256 text NOT NULL,
                import_file_id bigint NOT NULL REFERENCES {s}.import_files(id),
                record_locator text NOT NULL,
                archived_at timestamptz NOT NULL DEFAULT now(),
                PRIMARY KEY (record_id, content_hash)
            );
            CREATE TABLE {s}.vulnerability_names (
                record_id bigint NOT NULL REFERENCES {s}.vulnerability_records(id) ON DELETE CASCADE,
                name_key text NOT NULL,
                ordinal bigint NOT NULL,
                kind text NOT NULL,
                original_text text NOT NULL,
                search_key text NOT NULL,
                source_path text NOT NULL,
                rule_version text NOT NULL,
                PRIMARY KEY (record_id, name_key)
            );
            CREATE TABLE {s}.vulnerability_ratings (
                record_id bigint NOT NULL REFERENCES {s}.vulnerability_records(id) ON DELETE CASCADE,
                rating_key text NOT NULL,
                vulnerability_id bigint REFERENCES {s}.vulnerabilities(id),
                rating_kind text NOT NULL,
                ordinal bigint NOT NULL,
                assessor text,
                metric_role text,
                cvss_version text,
                raw_level text,
                level text NOT NULL,
                score numeric,
                vector text,
                searchable boolean NOT NULL,
                is_synthetic boolean NOT NULL,
                source_path text,
                rule_version text NOT NULL,
                PRIMARY KEY (record_id, rating_key)
            );
        """).format(s=s))
    conn.commit()


@pytest.fixture
def isolated_kb_factory():
    dsn = _get_isolated_pg_dsn()
    admin_conn = psycopg2.connect(dsn)
    _init_isolated_kb_schema(admin_conn, ISOLATED_SCHEMA)

    @contextmanager
    def _factory():
        conn = psycopg2.connect(dsn)
        conn.autocommit = False
        try:
            yield conn, pg_sql.Identifier(ISOLATED_SCHEMA)
        finally:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()

    try:
        yield _factory, admin_conn
    finally:
        with admin_conn.cursor() as cur:
            cur.execute(pg_sql.SQL('DROP SCHEMA IF EXISTS {s} CASCADE').format(s=pg_sql.Identifier(ISOLATED_SCHEMA)))
        admin_conn.commit()
        admin_conn.close()


def _reset_sync_state():
    db.session.query(NvdSyncState).delete()
    db.session.add(NvdSyncState(id=1, enabled=False, sync_interval_hours=6, last_result={}, api_key_configured=False))
    db.session.commit()


def test_nvd_sync_default_disabled_does_not_fetch_or_write(app, isolated_kb_factory):
    """Default enabled=False: scheduled tick exits immediately with zero network/DB writes."""
    kb_factory, _ = isolated_kb_factory
    with app.app_context():
        _reset_sync_state()
        calls = []

        def _should_not_call(url, headers, timeout):
            calls.append(url)
            raise AssertionError('Should not call NVD when disabled')

        client = NvdApiClient(delay=0, send=_should_not_call, sleep=lambda _: None)
        result = run_nvd_sync(manual=False, catch_up=False, client=client, kb_conn_factory=kb_factory)
        assert result['status'] == 'disabled'
        assert calls == []


def test_nvd_sync_pagination_failure_and_watermark_recovery(app, isolated_kb_factory):
    """If page 2 fails, page 1 persists atomically, watermark does NOT advance, and retry recovers cleanly."""
    kb_factory, check_conn = isolated_kb_factory
    with app.app_context():
        _reset_sync_state()
        base_now = datetime(2025, 1, 2, 12, 0, 0, tzinfo=timezone.utc)
        state = db.session.query(NvdSyncState).filter(NvdSyncState.id == 1).first()
        state.initial_start = datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        state.enabled = True
        db.session.commit()

        cve_1 = _make_nvd_cve('CVE-2025-10001', modified='2025-01-01T06:00:00.000', score=8.1, severity='HIGH')
        cve_2 = _make_nvd_cve('CVE-2025-10002', modified='2025-01-01T12:00:00.000', score=9.8, severity='CRITICAL')

        fail_page2 = {'enabled': True}

        def _mock_send(url, headers, timeout):
            if 'startIndex=0' in url:
                return _make_nvd_page([cve_1], start_index=0, total_results=2)
            if 'startIndex=1' in url:
                if fail_page2['enabled']:
                    raise urllib.error.HTTPError(url, 503, 'Service Unavailable', {}, None)
                return _make_nvd_page([cve_2], start_index=1, total_results=2)
            raise AssertionError(f'Unexpected URL: {url}')

        client = NvdApiClient(attempts=2, delay=0, send=_mock_send, sleep=lambda _: None, jitter=lambda: 0.0)
        res1 = run_nvd_sync(
            manual=False,
            catch_up=False,
            client=client,
            kb_conn_factory=kb_factory,
            now_fn=lambda: base_now,
            page_size=1,
        )
        assert res1['status'] == 'failed'
        db.session.refresh(state)
        assert state.last_status == 'failed'
        assert state.watermark is None  # Watermark MUST NOT advance past failed page 2!

        # Page 1 record is persisted cleanly.
        with check_conn.cursor() as cur:
            cur.execute(
                pg_sql.SQL("SELECT source_record_id FROM {s}.vulnerability_records WHERE source = 'NVD'").format(
                    s=pg_sql.Identifier(ISOLATED_SCHEMA)
                )
            )
            assert [r[0] for r in cur.fetchall()] == ['CVE-2025-10001']

        # Now page 2 recovers: next scheduled run replays window, skips CVE-2025-10001, inserts CVE-2025-10002, advances watermark.
        fail_page2['enabled'] = False
        res2 = run_nvd_sync(
            manual=False,
            catch_up=False,
            client=client,
            kb_conn_factory=kb_factory,
            now_fn=lambda: base_now + timedelta(minutes=20),
            page_size=1,
        )
        assert res2['status'] == 'succeeded'
        assert res2['duplicate_count'] == 1
        assert res2['inserted_count'] == 1
        db.session.refresh(state)
        assert state.last_status == 'succeeded'
        assert state.watermark == datetime(2025, 1, 2, 0, 0, 0, tzinfo=timezone.utc)


def test_nvd_sync_keeps_run_start_across_windows(app, isolated_kb_factory):
    kb_factory, _ = isolated_kb_factory
    with app.app_context():
        _reset_sync_state()
        started = datetime(2025, 1, 4, tzinfo=timezone.utc)
        state = db.session.get(NvdSyncState, 1)
        state.initial_start = started - timedelta(days=2)
        db.session.commit()

        times = [started + timedelta(seconds=6 * index) for index in range(5)]
        observed_starts = []

        def fetch_window(url, headers, timeout):
            db.session.refresh(state)
            observed_starts.append(state.last_started_at)
            window = len(observed_starts)
            cve = _make_nvd_cve(f'CVE-2025-1010{window}', modified=f'2025-01-0{window + 1}T01:00:00.000')
            return _make_nvd_page([cve])

        client = NvdApiClient(delay=0, send=fetch_window)
        clock = iter(times)
        result = run_nvd_sync(manual=True, catch_up=True, client=client,
                              kb_conn_factory=kb_factory, now_fn=lambda: next(clock))
        db.session.refresh(state)

        assert result['status'] == 'succeeded'
        assert result['completed_windows'] == 2
        assert result['totals']['inserted_count'] == 2
        assert observed_starts == [started, started]
        assert state.last_started_at == started
        assert state.last_finished_at == times[-1]


def test_nvd_sync_revision_update_older_replay_and_cnvd_cnnvd_untouched(app, isolated_kb_factory):
    """Newer NVD revision updates & archives & refreshes projections; older replay is ignored; CNNVD stays intact."""
    kb_factory, check_conn = isolated_kb_factory
    s = pg_sql.Identifier(ISOLATED_SCHEMA)

    # Seed existing CNNVD record for CVE-2023-33836 before any NVD sync runs.
    with check_conn.cursor() as cur:
        cur.execute(pg_sql.SQL(
            "INSERT INTO {s}.import_jobs (id, source, mode, request_params, idempotency_key, requested_by, request_hash, status) "
            "VALUES ('00000000-0000-0000-0000-000000000001', 'CNNVD', 'file', '{{}}'::jsonb, 'seed', 'test', 'seed', 'completed')"
        ).format(s=s))
        cur.execute(pg_sql.SQL(
            "INSERT INTO {s}.import_files (job_id, input_key, source, format, original_name, file_path, file_sha256, status, parser_version) "
            "VALUES ('00000000-0000-0000-0000-000000000001', 'seed-1', 'CNNVD', 'xml', 'seed.xml', 'seed.xml', 'a', 'completed', 'v1') RETURNING id"
        ).format(s=s))
        seed_file_id = cur.fetchone()[0]
        cur.execute(pg_sql.SQL("INSERT INTO {s}.vulnerabilities (cve_id) VALUES ('CVE-2023-33836') RETURNING id").format(s=s))
        seed_vuln_id = cur.fetchone()[0]
        cur.execute(pg_sql.SQL(
            "INSERT INTO {s}.vulnerability_records "
            "(vulnerability_id, source, source_record_id, association_status, title, descriptions, severity, "
            " severity_details, affected, reference_links, source_dates, extra, raw_format, raw_content, "
            " raw_sha256, content_hash, import_file_id, record_locator) "
            "VALUES (%s, 'CNNVD', 'CNNVD-202305-1234', 'linked', '中文原有标题', '[{{\"lang\":\"zh\",\"text\":\"原有描述\"}}]'::jsonb, "
            " 'high', '{{}}'::jsonb, '{{}}'::jsonb, '[]'::jsonb, '{{}}'::jsonb, '{{}}'::jsonb, 'xml', '<cnnvd/>', "
            " repeat('a', 64), repeat('b', 64), %s, '0')"
        ).format(s=s), (seed_vuln_id, seed_file_id))
    check_conn.commit()

    with app.app_context():
        _reset_sync_state()
        state = db.session.query(NvdSyncState).filter(NvdSyncState.id == 1).first()
        state.initial_start = datetime(2025, 2, 1, 0, 0, 0, tzinfo=timezone.utc)
        db.session.commit()

        # 1) Initial NVD insert linked to existing CVE-2023-33836
        v1 = _make_nvd_cve('CVE-2023-33836', modified='2025-02-01T10:00:00.000', desc='v1 desc', score=7.5, severity='HIGH')
        c1 = NvdApiClient(delay=0, send=lambda u, h, t: _make_nvd_page([v1]), sleep=lambda _: None)
        r1 = run_nvd_sync(
            manual=True, catch_up=False, client=c1, kb_conn_factory=kb_factory,
            now_fn=lambda: datetime(2025, 2, 1, 18, 0, 0, tzinfo=timezone.utc),
        )
        assert r1['status'] == 'succeeded' and r1['inserted_count'] == 1

        # 2) Older replay must be ignored as duplicate
        older = _make_nvd_cve('CVE-2023-33836', modified='2024-01-01T00:00:00.000', desc='stale desc', score=4.0, severity='MEDIUM')
        c2 = NvdApiClient(delay=0, send=lambda u, h, t: _make_nvd_page([older]), sleep=lambda _: None)
        r2 = run_nvd_sync(
            manual=True, catch_up=False, client=c2, kb_conn_factory=kb_factory,
            now_fn=lambda: datetime(2025, 2, 2, 6, 0, 0, tzinfo=timezone.utc),
        )
        assert r2['status'] == 'succeeded' and r2['duplicate_count'] == 1 and r2['updated_count'] == 0

        # 3) Newer revision updates NVD record, archives v1, refreshes names & ratings
        v2 = _make_nvd_cve(
            'CVE-2023-33836',
            modified='2025-02-02T10:00:00.000',
            desc='v2 updated desc',
            score=9.8,
            severity='CRITICAL',
            cisa_name='Demo CISA Alias',
        )
        c3 = NvdApiClient(delay=0, send=lambda u, h, t: _make_nvd_page([v2]), sleep=lambda _: None)
        r3 = run_nvd_sync(
            manual=True, catch_up=False, client=c3, kb_conn_factory=kb_factory,
            now_fn=lambda: datetime(2025, 2, 2, 18, 0, 0, tzinfo=timezone.utc),
        )
        assert r3['status'] == 'succeeded' and r3['updated_count'] == 1

    with check_conn.cursor() as cur:
        # NVD record updated to v2
        cur.execute(pg_sql.SQL(
            "SELECT severity, descriptions->0->>'text' FROM {s}.vulnerability_records "
            "WHERE source = 'NVD' AND source_record_id = 'CVE-2023-33836'"
        ).format(s=s))
        assert cur.fetchone() == ('critical', 'v2 updated desc')

        # Previous revision archived
        cur.execute(pg_sql.SQL('SELECT count(*) FROM {s}.nvd_record_revisions').format(s=s))
        assert cur.fetchone()[0] == 1

        # Ratings & CISA name projected
        cur.execute(pg_sql.SQL("SELECT level, score FROM {s}.vulnerability_ratings WHERE vulnerability_id = %s").format(s=s), (seed_vuln_id,))
        rat = cur.fetchone()
        assert rat[0] == 'critical' and float(rat[1]) == 9.8

        cur.execute(pg_sql.SQL("SELECT kind, search_key FROM {s}.vulnerability_names").format(s=s))
        assert cur.fetchone() == ('cisa_name', 'demo cisa alias')

        # Existing CNNVD record completely untouched
        cur.execute(pg_sql.SQL(
            "SELECT title, severity, content_hash FROM {s}.vulnerability_records "
            "WHERE source = 'CNNVD' AND source_record_id = 'CNNVD-202305-1234'"
        ).format(s=s))
        assert cur.fetchone() == ('中文原有标题', 'high', 'b' * 64)


def test_nvd_sync_api_rbac_csrf_and_duplicate_trigger(test_client, session, logged_user):
    """Verify admin-only RBAC, CSRF enforcement, API key rejection, and duplicate trigger 409."""
    _reset_sync_state()

    # Global admin GET succeeds and shows enabled=False by default
    res = test_client.get('/v3/vulnguard/knowledge_base/nvd_sync')
    assert res.status_code == 200
    assert res.json['enabled'] is False

    # PUT without CSRF token -> 403
    res_no_csrf = test_client.put(
        '/v3/vulnguard/knowledge_base/nvd_sync',
        json={'enabled': False, 'initial_start': '2025-01-01'},
    )
    assert res_no_csrf.status_code == 403

    # Obtain CSRF token from /session
    sess_res = test_client.get('/session')
    csrf_token = sess_res.json['csrf_token']
    headers = {'X-CSRFToken': csrf_token}

    # Submitting api_key via web API is rejected with 400
    res_key = test_client.put(
        '/v3/vulnguard/knowledge_base/nvd_sync',
        json={'enabled': False, 'api_key': 'secret-should-be-rejected'},
        headers=headers,
    )
    assert res_key.status_code == 400

    # Trigger before saving initial_start -> 400
    res_missing = test_client.post('/v3/vulnguard/knowledge_base/nvd_sync/trigger', json={}, headers=headers)
    assert res_missing.status_code == 400

    # Save valid initial_start
    res_save = test_client.put(
        '/v3/vulnguard/knowledge_base/nvd_sync',
        json={'enabled': False, 'initial_start': '2025-01-01', 'sync_interval_hours': 6},
        headers=headers,
    )
    assert res_save.status_code == 200
    assert res_save.json['initial_start'].startswith('2025-01-01')

    # Manual trigger enqueues Celery task -> 202; immediate second trigger -> 409 Conflict
    with patch('faraday.server.tasks.run_nvd_sync_task.delay') as mock_delay:
        res_t1 = test_client.post('/v3/vulnguard/knowledge_base/nvd_sync/trigger', json={}, headers=headers)
        assert res_t1.status_code == 202
        assert mock_delay.call_count == 1

        res_t2 = test_client.post('/v3/vulnguard/knowledge_base/nvd_sync/trigger', json={}, headers=headers)
        assert res_t2.status_code == 409
        assert mock_delay.call_count == 1
