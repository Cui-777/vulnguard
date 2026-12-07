"""
VulnGuard Knowledge Base NVD CVE API 2.0 incremental sync engine.

Designed for container worker execution (Celery + Beat), without Windows venv,
DPAPI, or web-process resident threads:
- Fixed official NVD CVE API 2.0 endpoint (defensive public metadata only).
- Reuses the vulnerability_agent schema & revision contract (same-CVE newer/same-ts
  update with revision archiving, older-replay skip, conflict detection, atomic
  per-page commits, and vulnerability_names / vulnerability_ratings projection).
- Never modifies CNVD/CNNVD records or VulnGuard workspace business tables.
- Watermark advances ONLY after an entire window completes with zero errors and
  zero conflicts; failures never advance past unpersisted pages.
"""
import hashlib
import json
import logging
import random
import re
import socket
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from email.utils import parsedate_to_datetime

from psycopg2 import sql as pg_sql
from psycopg2.extras import Json

from faraday.server.models import NvdSyncState, db
from faraday.server.utils.knowledge_base_db import (
    KnowledgeBaseConnectionError,
    KnowledgeBaseNotConfiguredError,
    is_nvd_api_key_configured,
    kb_write_connection,
    resolve_nvd_api_key,
)

logger = logging.getLogger(__name__)

# Fixed official NVD CVE API 2.0 endpoint (never user-configurable in API/UI).
NVD_API_BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

# Advisory locks:
# - NVD_SYNC_ADVISORY_LOCK runs on VulnGuard's own DB to serialize manual & scheduled syncs.
# - KB_IMPORT_XACT_LOCK matches the local KB ingestion lock on vulnerability_agent.
NVD_SYNC_ADVISORY_LOCK = 720261201
KB_IMPORT_XACT_LOCK = 720261105

OVERLAP = timedelta(minutes=15)
RETRY_DELAY = timedelta(minutes=15)
DEFAULT_SYNC_INTERVAL_HOURS = 6
MAX_WINDOW = timedelta(days=1)
DEFAULT_PAGE_SIZE = 500
MAX_RECORDS_PER_WINDOW = 100000
MAX_WINDOWS_PER_CATCHUP = 30
PARSER_VERSION = 'vulnguard-nvd-v1'
NAME_RULE_VERSION = 'nfkc-casefold-v1'
RATING_RULE_VERSION = 'nvd-cvss-v1'

CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')
KNOWN_LEVELS = frozenset(('critical', 'high', 'medium', 'low', 'none'))
REVISION_UPDATE_FIELDS = (
    'title',
    'descriptions',
    'severity',
    'severity_details',
    'affected',
    'remediation',
    'reference_links',
    'published_at',
    'source_dates',
    'extra',
    'raw_format',
    'raw_content',
    'content_hash',
    'raw_sha256',
    'import_file_id',
    'record_locator',
)


class NvdSyncError(RuntimeError):
    """Sanitized NVD sync error (never carries secrets or raw headers)."""


class NvdSnapshotChangedError(NvdSyncError):
    """Raised when NVD pagination total or CVE sequence drifts mid-window."""


def _canonical_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _normalize_name(value: str) -> str:
    return ' '.join(unicodedata.normalize('NFKC', value).casefold().split())


def parse_utc_instant(value):
    """Parse an ISO-8601 timestamp into timezone-aware UTC datetime, or return None."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith('Z'):
        raw = raw[:-1] + '+00:00'
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_nvd_timestamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='milliseconds')


class _RejectNvdRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_transport(url: str, headers: dict, timeout: int) -> bytes:
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_RejectNvdRedirect())
    with opener.open(req, timeout=timeout) as resp:
        return resp.read()


class NvdApiClient:
    """Rate-limited, bounded-retry HTTP client for the official NVD CVE API 2.0."""

    def __init__(
        self,
        api_key=None,
        attempts: int = 4,
        timeout: int = 30,
        delay=None,
        base_url: str = NVD_API_BASE,
        send=_default_transport,
        sleep=time.sleep,
        monotonic=time.monotonic,
        jitter=random.random,
    ):
        if attempts < 1 or timeout <= 0:
            raise ValueError('Invalid NVD client configuration')
        self.api_key = (api_key or '').strip() or None
        self.attempts = attempts
        self.timeout = timeout
        if delay is None:
            # Official NVD limits: ~50 req/30s with API key, ~5 req/30s anonymous.
            self.delay = 0.7 if self.api_key else 6.5
        else:
            self.delay = max(0.0, float(delay))
        self.base_url = base_url
        self.send = send
        self.sleep = sleep
        self.clock = monotonic
        self.jitter = jitter
        self._last_request_at = None

    def fetch_page(self, params: dict) -> bytes:
        url = self.base_url + '?' + urllib.parse.urlencode(params)
        headers = {
            'Accept': 'application/json',
            'User-Agent': 'VulnGuardNvdSync/1.0',
        }
        if self.api_key:
            headers['apiKey'] = self.api_key

        for attempt in range(1, self.attempts + 1):
            if self._last_request_at is not None and self.delay > 0:
                elapsed = self.clock() - self._last_request_at
                if elapsed < self.delay:
                    self.sleep(self.delay - elapsed)
            self._last_request_at = self.clock()

            retry_after = 0.0
            try:
                return self.send(url, headers, self.timeout)
            except urllib.error.HTTPError as exc:
                code = exc.code
                if code not in (429, 500, 502, 503, 504):
                    raise NvdSyncError(f'NVD API 返回不可重试状态码 HTTP {code}') from None
                header = exc.headers.get('Retry-After') if exc.headers else None
                if header:
                    try:
                        retry_after = max(0.0, float(header))
                    except ValueError:
                        try:
                            retry_after = max(
                                0.0,
                                (parsedate_to_datetime(header) - datetime.now(timezone.utc)).total_seconds(),
                            )
                        except (ValueError, TypeError):
                            retry_after = 0.0
                if retry_after > 60:
                    raise NvdSyncError('NVD API 限流要求较长退避时间，已中止本轮等待重试') from None
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError):
                pass

            if attempt < self.attempts:
                backoff = min(30.0, float(2 ** (attempt - 1))) + float(self.jitter())
                self.sleep(max(retry_after, backoff))

        raise NvdSyncError('NVD API 请求在重试次数内持续失败')


def validate_nvd_page(body: bytes, offset: int, page_size: int) -> dict:
    """Validate NVD CVE API 2.0 pagination envelope and record identities."""
    try:
        data = json.loads(body)
        if not isinstance(data, dict):
            raise ValueError('Response body must be a JSON object')
        if data.get('format') != 'NVD_CVE' or data.get('version') != '2.0':
            raise ValueError('Unexpected NVD response format or version')
        for key in ('startIndex', 'totalResults', 'resultsPerPage'):
            if type(data.get(key)) is not int or data[key] < 0:
                raise ValueError(f'Invalid pagination field: {key}')
        records = data.get('vulnerabilities')
        if not isinstance(records, list) or data['startIndex'] != offset:
            raise ValueError('Invalid startIndex or vulnerabilities list')
        if len(records) > page_size or data['resultsPerPage'] != len(records):
            raise ValueError('Invalid resultsPerPage count')
        if offset + len(records) > data['totalResults']:
            raise ValueError('Page range exceeds totalResults')
        if not records and offset < data['totalResults']:
            raise ValueError('Unexpected empty intermediate page')
        for entry in records:
            cve = entry['cve']
            if not isinstance(cve, dict) or not CVE_RE.fullmatch(cve.get('id', '')):
                raise ValueError('Invalid CVE identifier')
            if parse_utc_instant(cve.get('published')) is None:
                raise ValueError('Invalid CVE published timestamp')
            if parse_utc_instant(cve.get('lastModified')) is None:
                raise ValueError('Invalid CVE lastModified timestamp')
        return data
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise NvdSyncError(f'NVD 响应格式校验失败 ({type(exc).__name__})') from None


def parse_nvd_page_items(data: dict) -> list:
    """Transform validated NVD CVE API 2.0 page into vulnerability_agent record dicts."""
    items = []
    for idx, wrapper in enumerate(data.get('vulnerabilities', [])):
        cve = wrapper['cve']
        cve_id = cve['id']
        refs = [
            dict(key=f'ref-{j}', **ref)
            for j, ref in enumerate(cve.get('references', []))
            if isinstance(ref, dict)
        ]
        metrics = cve.get('metrics') if isinstance(cve.get('metrics'), dict) else {}
        nvd_scores = [
            m['cvssData']
            for k, ms in metrics.items()
            if k.startswith('cvssMetric') and isinstance(ms, list)
            for m in ms
            if isinstance(m, dict)
            and isinstance(m.get('cvssData'), dict)
            and m.get('source') == 'nvd@nist.gov'
        ]
        nvd_scores.sort(key=lambda v: (str(v.get('version', '')), v.get('baseScore', 0) or 0), reverse=True)
        level = str(nvd_scores[0].get('baseSeverity', 'unknown')).lower() if nvd_scores else 'unknown'
        if level not in KNOWN_LEVELS:
            level = 'unknown'

        raw_content = _canonical_json(cve)
        digest = _sha256(raw_content)
        descriptions = [
            {'lang': d.get('lang'), 'text': d.get('value')}
            for d in cve.get('descriptions', [])
            if isinstance(d, dict)
        ]
        items.append({
            'sid': cve_id,
            'cve_id': cve_id,
            'title': None,
            'cisa_name': (cve.get('cisaVulnerabilityName') or '').strip() if isinstance(cve.get('cisaVulnerabilityName'), str) else None,
            'descriptions': descriptions,
            'severity': level,
            'severity_details': {
                'metrics': metrics,
                'policy': 'NVD publisher; highest version then score',
            },
            'affected': {
                'format': 'nvd',
                'configurations': cve.get('configurations', []),
                'affected': cve.get('affected', []),
            },
            'remediation': None,
            'reference_links': refs,
            'published_at': parse_utc_instant(cve.get('published')),
            'source_dates': {
                'published': cve.get('published'),
                'modified': cve.get('lastModified'),
            },
            'extra': {
                'weaknesses': cve.get('weaknesses', []),
                'status': cve.get('vulnStatus'),
            },
            'raw_format': 'json',
            'raw_content': raw_content,
            'raw_sha256': digest,
            'content_hash': digest,
            'locator': str(idx),
        })
    return items


def _table_exists(cur, schema_name: str, table_name: str) -> bool:
    cur.execute('SELECT to_regclass(%s)', (f'{schema_name}.{table_name}',))
    row = cur.fetchone()
    return bool(row and row[0])


def _extract_nvd_rating_rows(record_id: int, vulnerability_id: int, metrics: dict) -> list:
    """Build vulnerability_ratings rows matching D:/20261023loudong RATINGS_SQL contract."""
    rows = []
    if not isinstance(metrics, dict):
        return rows
    for metric_key, entries in metrics.items():
        if not metric_key.startswith('cvssMetric') or not isinstance(entries, list):
            continue
        for ordinal, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict):
                continue
            cvss = entry.get('cvssData')
            if not isinstance(cvss, dict):
                continue
            if metric_key == 'cvssMetricV2':
                raw_level = (entry.get('baseSeverity') or '').strip() or (cvss.get('baseSeverity') or '').strip() or None
            else:
                raw_level = (cvss.get('baseSeverity') or '').strip() or (entry.get('baseSeverity') or '').strip() or None
            norm_level = raw_level.lower() if isinstance(raw_level, str) else ''
            level = norm_level if norm_level in KNOWN_LEVELS else 'unknown'

            score = None
            raw_score = cvss.get('baseScore')
            if raw_score is not None:
                try:
                    dec = Decimal(str(raw_score))
                    if Decimal('0') <= dec <= Decimal('10'):
                        score = dec
                except (InvalidOperation, ValueError):
                    score = None

            rating_key = f'{metric_key}:{ordinal}'
            source_path = f'severity_details.metrics.{metric_key}[{ordinal - 1}]'
            rows.append((
                record_id,
                rating_key,
                vulnerability_id,
                metric_key,
                ordinal,
                entry.get('source'),
                entry.get('type'),
                cvss.get('version'),
                raw_level,
                level,
                score,
                cvss.get('vectorString'),
                True,
                False,
                source_path,
                RATING_RULE_VERSION,
            ))
    return rows


def _project_nvd_names_and_ratings(cur, schema_id, schema_name: str, touched_records: list):
    """Refresh vulnerability_names and vulnerability_ratings for inserted/revised NVD records."""
    if not touched_records:
        return
    record_ids = [rec['record_id'] for rec in touched_records]

    if _table_exists(cur, schema_name, 'vulnerability_names'):
        cur.execute(
            pg_sql.SQL('DELETE FROM {s}.vulnerability_names WHERE record_id = ANY(%s)').format(s=schema_id),
            (record_ids,),
        )
        name_rows = []
        for rec in touched_records:
            item = rec['item']
            if item['extra'].get('status') == 'Rejected':
                continue
            ordinal = 0
            if item.get('title') and str(item['title']).strip():
                orig = str(item['title']).strip()
                skey = _normalize_name(orig)
                if skey:
                    ordinal += 1
                    name_rows.append((
                        rec['record_id'],
                        'title',
                        ordinal,
                        'title',
                        orig,
                        skey,
                        'title',
                        NAME_RULE_VERSION,
                    ))
            cisa_name = item.get('cisa_name')
            if cisa_name:
                skey = _normalize_name(cisa_name)
                if skey:
                    ordinal += 1
                    name_rows.append((
                        rec['record_id'],
                        'raw_content.cisaVulnerabilityName',
                        ordinal,
                        'cisa_name',
                        cisa_name,
                        skey,
                        'raw_content.cisaVulnerabilityName',
                        NAME_RULE_VERSION,
                    ))
        if name_rows:
            cur.executemany(
                pg_sql.SQL(
                    'INSERT INTO {s}.vulnerability_names '
                    '(record_id, name_key, ordinal, kind, original_text, search_key, source_path, rule_version) '
                    'VALUES (%s, %s, %s, %s, %s, %s, %s, %s) '
                    'ON CONFLICT (record_id, name_key) DO NOTHING'
                ).format(s=schema_id),
                name_rows,
            )

    # Installed knowledge bases project ratings with their own authoritative trigger.
    # A minimal or older schema may have the table without that trigger.
    cur.execute(
        'SELECT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = %s::regclass '
        "AND tgname = 'sync_vulnerability_ratings' AND NOT tgisinternal AND tgenabled IN ('O', 'A'))",
        (pg_sql.Identifier(schema_name, 'vulnerability_records').as_string(cur),),
    )
    has_rating_trigger = cur.fetchone()[0]
    if not has_rating_trigger and _table_exists(cur, schema_name, 'vulnerability_ratings'):
        cur.execute(
            pg_sql.SQL('DELETE FROM {s}.vulnerability_ratings WHERE record_id = ANY(%s)').format(s=schema_id),
            (record_ids,),
        )
        rating_rows = []
        for rec in touched_records:
            metrics = rec['item']['severity_details'].get('metrics', {})
            rating_rows.extend(_extract_nvd_rating_rows(rec['record_id'], rec['vulnerability_id'], metrics))
        if rating_rows:
            cur.executemany(
                pg_sql.SQL(
                    'INSERT INTO {s}.vulnerability_ratings '
                    '(record_id, rating_key, vulnerability_id, rating_kind, ordinal, assessor, metric_role, '
                    ' cvss_version, raw_level, level, score, vector, searchable, is_synthetic, source_path, rule_version) '
                    'VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) '
                    'ON CONFLICT (record_id, rating_key) DO UPDATE SET '
                    'vulnerability_id = EXCLUDED.vulnerability_id, rating_kind = EXCLUDED.rating_kind, '
                    'ordinal = EXCLUDED.ordinal, assessor = EXCLUDED.assessor, metric_role = EXCLUDED.metric_role, '
                    'cvss_version = EXCLUDED.cvss_version, raw_level = EXCLUDED.raw_level, level = EXCLUDED.level, '
                    'score = EXCLUDED.score, vector = EXCLUDED.vector, searchable = EXCLUDED.searchable, '
                    'is_synthetic = EXCLUDED.is_synthetic, source_path = EXCLUDED.source_path, '
                    'rule_version = EXCLUDED.rule_version'
                ).format(s=schema_id),
                rating_rows,
            )


def store_nvd_page(cur, schema_id, schema_name: str, items: list, file_id: int) -> dict:
    """Persist one page of NVD items atomically in the active KB DB transaction.

    Contract (aligned with D:/20261023loudong/ingestion/nvd_revisions.py):
    - Identical content_hash -> duplicate_count += 1 (no-op).
    - Missing/invalid modified timestamp -> conflict_count += 1 (blocks watermark advance).
    - Incoming modified < current modified -> duplicate_count += 1 (older replay ignored).
    - Incoming modified >= current modified -> archive to nvd_record_revisions (if table exists)
      and update only the NVD record; CNVD/CNNVD rows are never touched.
    - New NVD record -> upsert vuln.vulnerabilities(cve_id) and insert into vulnerability_records.
    - Refresh vulnerability_names and vulnerability_ratings in the same transaction.
    """
    counts = {
        'inserted_count': 0,
        'updated_count': 0,
        'duplicate_count': 0,
        'conflict_count': 0,
        'conflicts': [],
    }
    if not items:
        return counts

    sids = [item['sid'] for item in items]
    cur.execute(
        pg_sql.SQL(
            "SELECT source_record_id, id, vulnerability_id, content_hash, source_dates->>'modified' "
            "FROM {s}.vulnerability_records "
            "WHERE source = 'NVD' AND source_record_id = ANY(%s)"
        ).format(s=schema_id),
        (sids,),
    )
    existing = {row[0]: row[1:] for row in cur.fetchall()}
    has_revisions_table = _table_exists(cur, schema_name, 'nvd_record_revisions')
    touched = []

    for item in items:
        sid = item['sid']
        old = existing.get(sid)
        if old and old[2] == item['content_hash']:
            counts['duplicate_count'] += 1
            continue

        incoming_mod = parse_utc_instant(item['source_dates'].get('modified'))
        current_mod = parse_utc_instant(old[3]) if old else None
        if incoming_mod is None or (old and current_mod is None):
            counts['conflict_count'] += 1
            counts['conflicts'].append(sid)
            continue

        # Older replay must never overwrite a newer NVD revision.
        if old and incoming_mod < current_mod:
            counts['duplicate_count'] += 1
            continue

        if old:
            record_id, vuln_id = old[0], old[1]
            if has_revisions_table:
                cur.execute(
                    pg_sql.SQL(
                        'INSERT INTO {s}.nvd_record_revisions '
                        '(record_id, content_hash, modified_at, raw_content, raw_sha256, import_file_id, record_locator) '
                        'SELECT id, content_hash, %s, raw_content, raw_sha256, import_file_id, record_locator '
                        'FROM {s}.vulnerability_records WHERE id = %s '
                        'ON CONFLICT (record_id, content_hash) DO NOTHING'
                    ).format(s=schema_id),
                    (current_mod, record_id),
                )
            values = dict(item, import_file_id=file_id, record_locator=item['locator'])
            assignments = pg_sql.SQL(', ').join(
                pg_sql.SQL('{} = %s').format(pg_sql.Identifier(field))
                for field in REVISION_UPDATE_FIELDS
            )
            params = [
                Json(values[field]) if isinstance(values[field], (dict, list)) else values[field]
                for field in REVISION_UPDATE_FIELDS
            ] + [record_id]
            cur.execute(
                pg_sql.SQL("UPDATE {s}.vulnerability_records SET {fields} WHERE id = %s AND source = 'NVD'").format(
                    s=schema_id,
                    fields=assignments,
                ),
                params,
            )
            counts['updated_count'] += 1
            touched.append({'record_id': record_id, 'vulnerability_id': vuln_id, 'item': item})
        else:
            cur.execute(
                pg_sql.SQL(
                    'INSERT INTO {s}.vulnerabilities (cve_id) VALUES (%s) '
                    'ON CONFLICT (cve_id) DO UPDATE SET cve_id = EXCLUDED.cve_id '
                    'RETURNING id'
                ).format(s=schema_id),
                (item['cve_id'],),
            )
            vuln_id = cur.fetchone()[0]
            cur.execute(
                pg_sql.SQL(
                    'INSERT INTO {s}.vulnerability_records ('
                    'vulnerability_id, source, source_record_id, association_status, '
                    'title, descriptions, severity, severity_details, affected, remediation, '
                    'reference_links, published_at, source_dates, extra, raw_format, '
                    'raw_content, content_hash, raw_sha256, import_file_id, record_locator'
                    ') VALUES ('
                    "%s, 'NVD', %s, 'linked', "
                    '%s, %s, %s, %s, %s, %s, '
                    '%s, %s, %s, %s, %s, '
                    '%s, %s, %s, %s, %s'
                    ') RETURNING id'
                ).format(s=schema_id),
                (
                    vuln_id,
                    sid,
                    item['title'],
                    Json(item['descriptions']),
                    item['severity'],
                    Json(item['severity_details']),
                    Json(item['affected']),
                    Json(item['remediation']) if item['remediation'] is not None else None,
                    Json(item['reference_links']),
                    item['published_at'],
                    Json(item['source_dates']),
                    Json(item['extra']),
                    item['raw_format'],
                    item['raw_content'],
                    item['content_hash'],
                    item['raw_sha256'],
                    file_id,
                    item['locator'],
                ),
            )
            record_id = cur.fetchone()[0]
            counts['inserted_count'] += 1
            touched.append({'record_id': record_id, 'vulnerability_id': vuln_id, 'item': item})

    _project_nvd_names_and_ratings(cur, schema_id, schema_name, touched)
    return counts


def sync_nvd_window(
    start: datetime,
    end: datetime,
    *,
    client: NvdApiClient,
    kb_conn_factory=kb_write_connection,
    page_size: int = DEFAULT_PAGE_SIZE,
    max_records: int = MAX_RECORDS_PER_WINDOW,
) -> dict:
    """Fetch all pages for [start, end] from NVD API 2.0 and persist atomically per page."""
    if not 1 <= page_size <= 2000:
        raise ValueError('page_size must be between 1 and 2000')
    if start >= end or (end - start) > timedelta(days=30):
        raise ValueError('Invalid NVD sync window bounds')

    job_id = str(uuid.uuid4())
    params_meta = {
        'kind': 'modified',
        'start': start.astimezone(timezone.utc).isoformat(),
        'end': end.astimezone(timezone.utc).isoformat(),
        'page_size': page_size,
        'max_records': max_records,
        'apply_nvd_revisions': True,
    }
    request_hash = _sha256(_canonical_json({'source': 'NVD', 'mode': 'api', **params_meta}))
    base_query = {
        'lastModStartDate': _format_nvd_timestamp(start),
        'lastModEndDate': _format_nvd_timestamp(end),
        'resultsPerPage': page_size,
    }

    totals = {
        'job_id': job_id,
        'fetched_count': 0,
        'processed_count': 0,
        'inserted_count': 0,
        'updated_count': 0,
        'duplicate_count': 0,
        'conflict_count': 0,
        'pages': 0,
    }

    with kb_conn_factory() as (conn, schema_id):
        schema_name = schema_id.string
        with conn.cursor() as cur:
            cur.execute(
                pg_sql.SQL(
                    "INSERT INTO {s}.import_jobs ("
                    "id, source, mode, request_params, idempotency_key, requested_by, "
                    "request_hash, status, started_at, heartbeat_at, attempt_count"
                    ") VALUES (%s, 'NVD', 'api', %s, %s, 'vulnguard-nvd-sync', %s, 'running', now(), now(), 1)"
                ).format(s=schema_id),
                (job_id, Json(params_meta), job_id, request_hash),
            )
        conn.commit()

        file_id = None
        seen_ids = set()
        expected = None
        offset = 0
        page_no = 0
        try:
            while True:
                file_id = None
                query = dict(base_query, startIndex=offset)
                body = client.fetch_page(query)
                body_sha = hashlib.sha256(body).hexdigest()

                with conn.cursor() as cur:
                    cur.execute(
                        pg_sql.SQL(
                            "INSERT INTO {s}.import_files ("
                            "job_id, input_key, source, format, original_name, file_path, "
                            "file_sha256, origin, acquired_at, status, parser_version"
                            ") VALUES (%s, %s, 'NVD', 'json', %s, %s, %s, %s, now(), 'processing', %s) "
                            "RETURNING id"
                        ).format(s=schema_id),
                        (
                            job_id,
                            f'api-page-{page_no}',
                            f'page-{page_no:08d}.json',
                            f'nvd-api://{job_id}/page-{page_no:08d}.json',
                            body_sha,
                            client.base_url + '?' + urllib.parse.urlencode(query),
                            PARSER_VERSION,
                        ),
                    )
                    file_id = cur.fetchone()[0]
                conn.commit()

                data = validate_nvd_page(body, offset, page_size)
                page_ids = [entry['cve']['id'] for entry in data['vulnerabilities']]
                if expected is None:
                    expected = data['totalResults']
                if expected != data['totalResults'] or len(set(page_ids)) != len(page_ids) or seen_ids.intersection(page_ids):
                    raise NvdSnapshotChangedError('NVD 分页快照在同步过程中发生变化，已中止本轮等待重试')
                if totals['fetched_count'] + len(page_ids) > max_records or expected > max_records:
                    raise NvdSyncError('单窗口记录数超过上限，请缩小同步窗口后重试')

                seen_ids.update(page_ids)
                items = parse_nvd_page_items(data)

                # Atomic per-page commit: records, revisions, projections, file & job counters together.
                with conn.cursor() as cur:
                    cur.execute('SELECT pg_advisory_xact_lock(%s)', (KB_IMPORT_XACT_LOCK,))
                    page_counts = store_nvd_page(cur, schema_id, schema_name, items, file_id)
                    next_fetched = totals['fetched_count'] + len(page_ids)
                    next_processed = totals['processed_count'] + len(items)
                    next_inserted = totals['inserted_count'] + page_counts['inserted_count']
                    next_updated = totals['updated_count'] + page_counts['updated_count']
                    next_duplicate = totals['duplicate_count'] + page_counts['duplicate_count']
                    next_conflict = totals['conflict_count'] + page_counts['conflict_count']

                    file_status = 'partial' if page_counts['conflict_count'] > 0 else 'completed'
                    cur.execute(
                        pg_sql.SQL(
                            'UPDATE {s}.import_files SET status = %s, checkpoint = %s, result = %s WHERE id = %s'
                        ).format(s=schema_id),
                        (file_status, len(items), Json(page_counts), file_id),
                    )
                    cur.execute(
                        pg_sql.SQL(
                            'UPDATE {s}.import_jobs '
                            'SET fetched_count = %s, expected_count = %s, processed_count = %s, '
                            '    inserted_count = %s, duplicate_count = %s, conflict_count = %s, '
                            '    heartbeat_at = now(), progress = %s '
                            'WHERE id = %s'
                        ).format(s=schema_id),
                        (
                            next_fetched,
                            expected,
                            next_processed,
                            next_inserted + next_updated,
                            next_duplicate,
                            next_conflict,
                            Json({'page': page_no + 1, 'offset': offset + len(items), 'updated_count': next_updated}),
                            job_id,
                        ),
                    )
                conn.commit()

                totals['fetched_count'] = next_fetched
                totals['processed_count'] = next_processed
                totals['inserted_count'] = next_inserted
                totals['updated_count'] = next_updated
                totals['duplicate_count'] = next_duplicate
                totals['conflict_count'] = next_conflict
                page_no += 1
                totals['pages'] = page_no
                offset += len(items)
                if offset >= expected:
                    break

            outcome = 'partial' if totals['conflict_count'] > 0 else 'complete'
            with conn.cursor() as cur:
                cur.execute(
                    pg_sql.SQL(
                        "UPDATE {s}.import_jobs "
                        "SET status = 'completed', outcome = %s, expected_count = %s, "
                        "    finished_at = now(), heartbeat_at = now(), progress = %s "
                        "WHERE id = %s"
                    ).format(s=schema_id),
                    (
                        outcome,
                        totals['fetched_count'],
                        Json({'pages': page_no, 'updated_count': totals['updated_count']}),
                        job_id,
                    ),
                )
            conn.commit()
            totals['status'] = 'completed'
            totals['outcome'] = outcome
            return totals

        except Exception as exc:
            conn.rollback()
            error_code = type(exc).__name__
            try:
                with conn.cursor() as cur:
                    if file_id is not None:
                        cur.execute(
                            pg_sql.SQL(
                                "UPDATE {s}.import_files SET status = 'failed', result = %s "
                                "WHERE id = %s AND status = 'processing'"
                            ).format(s=schema_id),
                            (Json({'error_code': error_code}), file_id),
                        )
                    cur.execute(
                        pg_sql.SQL(
                            "UPDATE {s}.import_jobs "
                            "SET status = 'failed', "
                            "    outcome = CASE WHEN processed_count > 0 THEN 'partial' ELSE 'failed' END, "
                            "    last_error_code = %s, finished_at = now(), heartbeat_at = now() "
                            "WHERE id = %s"
                        ).format(s=schema_id),
                        (error_code, job_id),
                    )
                conn.commit()
            except Exception:
                conn.rollback()
            raise


# ---------------------------------------------------------------------------
# Singleton state & shared advisory-lock orchestration (VulnGuard faraday DB)
# ---------------------------------------------------------------------------

def ensure_nvd_sync_state() -> NvdSyncState:
    """Return singleton NvdSyncState row (id=1), creating it with enabled=False if absent."""
    state = db.session.query(NvdSyncState).filter(NvdSyncState.id == 1).first()
    if state is None:
        state = NvdSyncState(
            id=1,
            enabled=False,
            sync_interval_hours=DEFAULT_SYNC_INTERVAL_HOURS,
            last_result={},
            api_key_configured=False,
        )
        db.session.add(state)
        db.session.commit()
    return state


def is_nvd_sync_lock_held() -> bool:
    """Check whether another worker currently holds the NVD sync advisory lock."""
    raw_conn = db.engine.raw_connection()
    try:
        with raw_conn.cursor() as cur:
            cur.execute('SELECT pg_try_advisory_lock(%s)', (NVD_SYNC_ADVISORY_LOCK,))
            acquired = bool(cur.fetchone()[0])
            if acquired:
                cur.execute('SELECT pg_advisory_unlock(%s)', (NVD_SYNC_ADVISORY_LOCK,))
                return False
            return True
    finally:
        raw_conn.close()


def compute_next_window(initial_start: datetime, watermark, now: datetime):
    """Compute next bounded [start, end] sync window with 15m overlap, or None if caught up."""
    cutoff = (now - OVERLAP).replace(microsecond=0)
    if watermark is not None:
        start = max(initial_start, watermark - OVERLAP)
    else:
        start = initial_start
    end = min(cutoff, start + MAX_WINDOW)
    anchor = watermark if watermark is not None else initial_start
    if end <= anchor:
        return None
    return start, end, end < cutoff


def _sanitize_error(exc: Exception) -> str:
    if isinstance(exc, (NvdSyncError, KnowledgeBaseNotConfiguredError, KnowledgeBaseConnectionError)):
        return str(exc)
    return f'NVD 同步异常 ({type(exc).__name__})'


def run_nvd_sync(
    *,
    manual: bool = False,
    catch_up: bool = False,
    client: NvdApiClient = None,
    kb_conn_factory=kb_write_connection,
    now_fn=None,
    page_size: int = DEFAULT_PAGE_SIZE,
    max_windows: int = MAX_WINDOWS_PER_CATCHUP,
) -> dict:
    """Execute scheduled or manual NVD incremental sync under a shared advisory mutex."""
    now_provider = now_fn or (lambda: datetime.now(timezone.utc))
    lock_conn = db.engine.raw_connection()
    lock_acquired = False
    try:
        with lock_conn.cursor() as cur:
            cur.execute('SELECT pg_try_advisory_lock(%s)', (NVD_SYNC_ADVISORY_LOCK,))
            lock_acquired = bool(cur.fetchone()[0])
        if not lock_acquired:
            return {'status': 'busy'}

        state = ensure_nvd_sync_state()
        key_configured = is_nvd_api_key_configured()
        if state.api_key_configured != key_configured:
            state.api_key_configured = key_configured
            db.session.commit()

        now = now_provider()
        if not manual and not state.enabled:
            return {'status': 'disabled'}
        if state.initial_start is None:
            return {'status': 'missing_start'}
        if not manual and state.next_run_at is not None and state.next_run_at > now:
            return {'status': 'not_due'}

        pending = compute_next_window(state.initial_start, state.watermark, now)
        if pending is None:
            interval = timedelta(hours=state.sync_interval_hours or DEFAULT_SYNC_INTERVAL_HOURS)
            state.last_finished_at = now
            if state.last_status in (NvdSyncState.STATUS_QUEUED, NvdSyncState.STATUS_RUNNING):
                state.last_status = NvdSyncState.STATUS_SUCCEEDED
            state.next_run_at = now + interval
            db.session.commit()
            return {'status': 'no_window'}

        target_iso = (now - OVERLAP).replace(microsecond=0).isoformat()
        agg_totals = {
            'completed_windows': 0,
            'fetched_count': 0,
            'processed_count': 0,
            'inserted_count': 0,
            'updated_count': 0,
            'duplicate_count': 0,
            'conflict_count': 0,
        }

        if client is None:
            api_key = resolve_nvd_api_key()
            client = NvdApiClient(api_key=api_key)

        windows_run = 0
        last_summary = {}
        final_status = NvdSyncState.STATUS_SUCCEEDED

        while True:
            db.session.refresh(state)
            pending = compute_next_window(state.initial_start, state.watermark, now)
            if pending is None:
                break
            win_start, win_end, has_more = pending
            run_now = now_provider()
            summary = {
                'start': win_start.isoformat(),
                'end': win_end.isoformat(),
                'target': target_iso if catch_up else None,
                'completed_windows': agg_totals['completed_windows'],
                'totals': dict(agg_totals),
            }
            state.last_status = NvdSyncState.STATUS_RUNNING
            state.last_trigger = 'manual' if manual else 'scheduled'
            if windows_run == 0:
                state.last_started_at = now
            state.last_finished_at = None
            state.last_error = None
            state.next_run_at = run_now + RETRY_DELAY
            state.last_result = summary
            db.session.commit()

            try:
                imported = sync_nvd_window(
                    win_start,
                    win_end,
                    client=client,
                    kb_conn_factory=kb_conn_factory,
                    page_size=page_size,
                )
                summary.update(imported)
                if imported.get('conflict_count', 0) > 0:
                    final_status = NvdSyncState.STATUS_CONFLICTS
                    error_msg = f"本轮存在 {imported['conflict_count']} 条记录时间戳冲突，同步水位未推进"
                else:
                    final_status = NvdSyncState.STATUS_SUCCEEDED
                    error_msg = None
            except Exception as exc:
                final_status = NvdSyncState.STATUS_FAILED
                error_msg = _sanitize_error(exc)
                summary['error'] = error_msg
                logger.warning('NVD incremental sync failed: %s', type(exc).__name__)

            finished_at = now_provider()
            succeeded = final_status == NvdSyncState.STATUS_SUCCEEDED
            if succeeded:
                agg_totals['completed_windows'] += 1
                for counter in (
                    'fetched_count',
                    'processed_count',
                    'inserted_count',
                    'updated_count',
                    'duplicate_count',
                    'conflict_count',
                ):
                    agg_totals[counter] += int(summary.get(counter, 0))
                summary['completed_windows'] = agg_totals['completed_windows']
                summary['totals'] = dict(agg_totals)
                # Watermark advances ONLY after the entire window persists cleanly.
                state.watermark = win_end
                state.last_success_at = finished_at

            windows_run += 1
            should_continue = bool(catch_up and succeeded and has_more and windows_run < max_windows)
            interval = timedelta(hours=state.sync_interval_hours or DEFAULT_SYNC_INTERVAL_HOURS)
            if succeeded and has_more:
                next_run = finished_at
            elif succeeded:
                next_run = finished_at + interval
            else:
                next_run = finished_at + RETRY_DELAY

            state.last_status = NvdSyncState.STATUS_RUNNING if should_continue else final_status
            state.last_finished_at = None if should_continue else finished_at
            state.last_error = error_msg
            state.next_run_at = next_run
            state.last_result = summary
            db.session.commit()
            last_summary = summary

            if not should_continue:
                break

        return {**last_summary, 'status': final_status}
    finally:
        if lock_acquired:
            try:
                with lock_conn.cursor() as cur:
                    cur.execute('SELECT pg_advisory_unlock(%s)', (NVD_SYNC_ADVISORY_LOCK,))
            except Exception:
                pass
        try:
            lock_conn.close()
        except Exception:
            pass
