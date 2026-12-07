"""
Read-only Vulnerability Knowledge Base API for VulnGuard.

Mounted under workspace routes so authentication and workspace membership checks
are reused automatically, while remaining accessible on read-only workspaces.
Queries only structured public vulnerability metadata from the isolated KB database.
"""
import re
import unicodedata
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
from http.client import (
    ACCEPTED as HTTP_ACCEPTED,
    BAD_REQUEST as HTTP_BAD_REQUEST,
    CONFLICT as HTTP_CONFLICT,
    FORBIDDEN as HTTP_FORBIDDEN,
    NOT_FOUND as HTTP_NOT_FOUND,
    OK as HTTP_OK,
    SERVICE_UNAVAILABLE as HTTP_SERVICE_UNAVAILABLE,
)

from flask import Blueprint, abort, jsonify, make_response, request
from flask_login import current_user
from flask_wtf.csrf import validate_csrf
from psycopg2 import sql as pg_sql
from wtforms import ValidationError

from faraday.server.api.base import get_workspace
from faraday.server.models import NvdSyncState, db
from faraday.server.utils.knowledge_base_db import (
    KnowledgeBaseConnectionError,
    KnowledgeBaseNotConfiguredError,
    is_kb_configured,
    kb_read_cursor,
)
from faraday.server.utils.knowledge_base_nvd_sync import (
    OVERLAP as NVD_SYNC_OVERLAP,
    ensure_nvd_sync_state,
    is_nvd_sync_lock_held,
    parse_utc_instant,
)
from faraday.server.utils.vulnguard_rbac import require_global_admin, require_workspace_access

knowledge_base_api = Blueprint('knowledge_base_api', __name__)

SOURCES = ('NVD', 'CNVD', 'CNNVD')
VALID_LEVELS = ('critical', 'high', 'medium', 'low', 'none', 'unknown')
LEVEL_ALIASES = {'med': 'medium', 'info': 'none'}
MAX_PAGE_SIZE = 50
MAX_PAGE = 10000
DEFAULT_PAGE_SIZE = 20

CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$', re.IGNORECASE)
CNVD_RE = re.compile(r'^CNVD-\d{4}-\d+$', re.IGNORECASE)
CNNVD_RE = re.compile(r'^CNNVD-\d{6}-\d+$', re.IGNORECASE)
EMPTY_PAV_RE = re.compile(r'^(?:<PAV\s*/>|<PAV\s*>\s*</PAV\s*>)$', re.IGNORECASE)


def _normalize_name(value: str) -> str:
    return ' '.join(unicodedata.normalize('NFKC', value).casefold().split())


def _escape_like(term: str) -> str:
    return term.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def _to_iso(value):
    if isinstance(value, date):
        return value.isoformat()
    return value


def _published_date(record) -> date | None:
    published_at = record.get('published_at')
    if isinstance(published_at, datetime):
        return published_at.date()
    if isinstance(published_at, date):
        return published_at

    source_dates = record.get('source_dates')
    if not isinstance(source_dates, dict):
        return None

    # CNVD calls its publication date openTime. Other sources use published.
    keys = ('openTime', 'published') if record.get('source') == 'CNVD' else ('published',)
    for key in keys:
        value = source_dates.get(key)
        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value.strip()).date()
            except ValueError:
                continue
    return None


def _to_float(value):
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _has_text(value) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict):
        return any(_has_text(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_text(v) for v in value)
    return value is not None


def _parse_pagination():
    raw_page = request.args.get('page', '1')
    raw_size = request.args.get('page_size', str(DEFAULT_PAGE_SIZE))
    try:
        page = int(raw_page)
        page_size = int(raw_size)
    except ValueError:
        abort(HTTP_BAD_REQUEST, 'page and page_size must be integers')
    if not 1 <= page <= MAX_PAGE:
        abort(HTTP_BAD_REQUEST, f'page must be between 1 and {MAX_PAGE}')
    if not 1 <= page_size <= MAX_PAGE_SIZE:
        abort(HTTP_BAD_REQUEST, f'page_size must be between 1 and {MAX_PAGE_SIZE}')
    return page, page_size


def _parse_severity():
    raw = (request.args.get('severity') or '').strip().lower()
    if not raw:
        return None
    normalized = LEVEL_ALIASES.get(raw, raw)
    if normalized not in VALID_LEVELS:
        abort(HTTP_BAD_REQUEST, f'Invalid severity filter: {raw}')
    return normalized


def _detect_identifier(keyword: str):
    if CVE_RE.match(keyword):
        return 'cve', keyword.upper()
    if CNVD_RE.match(keyword):
        return 'CNVD', keyword.upper()
    if CNNVD_RE.match(keyword):
        return 'CNNVD', keyword.upper()
    return None, None


def _sanitize_url(url):
    if not isinstance(url, str):
        return None
    trimmed = url.strip()
    if trimmed.startswith('https://') or trimmed.startswith('http://'):
        return trimmed
    return None


def _extract_descriptions(raw_descriptions, source: str):
    items = []
    if isinstance(raw_descriptions, list):
        for entry in raw_descriptions:
            if not isinstance(entry, dict):
                continue
            text = (entry.get('text') or entry.get('value') or '').strip()
            if not text:
                continue
            lang = (entry.get('lang') or ('zh' if source in ('CNVD', 'CNNVD') else '')).strip()
            items.append({'lang': lang or 'unknown', 'text': text})
    zh_desc = next((d['text'] for d in items if d['lang'].lower().startswith('zh')), None)
    fallback_desc = None
    fallback_lang = None
    if not zh_desc and items:
        fallback_desc = items[0]['text']
        fallback_lang = items[0]['lang']
    return zh_desc, fallback_desc, fallback_lang, items


_VERSION_STATUS_LABELS = {'affected': '受影响', 'unaffected': '不受影响', 'unknown': '状态未知'}


def _format_affected_version(entry: dict) -> str | None:
    version = entry.get('version')
    if not isinstance(version, str) or not version.strip():
        return None

    version = version.strip()
    upper_exclusive = entry.get('lessThan')
    upper_inclusive = entry.get('lessThanOrEqual')
    if isinstance(upper_exclusive, str) and upper_exclusive.strip():
        upper_exclusive = upper_exclusive.strip()
        version = f'≥ {version}' if upper_exclusive == '*' else f'≥ {version} 且 < {upper_exclusive}'
    elif isinstance(upper_inclusive, str) and upper_inclusive.strip():
        version = f'≥ {version} 且 ≤ {upper_inclusive.strip()}'

    status = _VERSION_STATUS_LABELS.get(str(entry.get('status')), '状态未知')
    changes = entry.get('changes')
    if isinstance(changes, list):
        for change in changes:
            if isinstance(change, dict) and isinstance(change.get('at'), str) and change['at'].strip():
                new_status = _VERSION_STATUS_LABELS.get(str(change.get('status')), '状态未知')
                version += f'（从 {change["at"].strip()} 起：{new_status}）'
    return f'{status}：{version}'


def _extract_nvd_affected_products(groups: list) -> list[str]:
    products = []
    for group in groups:
        entries = group.get('affectedData') if isinstance(group, dict) else None
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name_parts = []
            for key in ('vendor', 'product'):
                part = entry.get(key)
                if isinstance(part, str) and part.strip().lower() not in ('', 'n/a'):
                    name_parts.append(part.strip())
            if not name_parts:
                continue
            name = ' / '.join(dict.fromkeys(name_parts))
            versions = entry.get('versions')
            labels = []
            if isinstance(versions, list):
                for version in versions:
                    if isinstance(version, dict):
                        label = _format_affected_version(version)
                        if label:
                            labels.append(label)
            default_status = _VERSION_STATUS_LABELS.get(str(entry.get('defaultStatus')))
            if default_status:
                labels.append(f'其他版本：{default_status}')
            products.append(f"{name}：{'；'.join(labels)}" if labels else name)
            if len(products) >= 50:
                return products
    return products


def _extract_affected_summary(affected):
    if not isinstance(affected, dict) or not affected:
        return {'has_data': False, 'products': [], 'notes': []}

    products = []
    notes = []

    nvd_groups = affected.get('affected')
    if isinstance(nvd_groups, list):
        products.extend(_extract_nvd_affected_products(nvd_groups))

    raw_products = affected.get('products')
    if isinstance(raw_products, list):
        for item in raw_products[:50]:
            if isinstance(item, str) and item.strip():
                products.append(item.strip())
            elif isinstance(item, dict):
                parts = [
                    str(item.get(k)).strip()
                    for k in ('vendor', 'product', 'version', 'versions', 'cpe', 'name')
                    if item.get(k) and str(item.get(k)).strip()
                ]
                if parts:
                    products.append(' / '.join(parts))

    for key in ('vendor', 'product'):
        val = affected.get(key)
        if isinstance(val, str) and val.strip():
            products.append(val.strip())

    # NVD configurations can also include products used as applicability conditions.
    configs = affected.get('configurations')
    if isinstance(configs, list):
        for cfg in configs:
            if len(products) >= 50:
                break
            nodes = cfg.get('nodes') if isinstance(cfg, dict) else None
            if not isinstance(nodes, list):
                continue
            for node in nodes:
                if len(products) >= 50:
                    break
                cpe_matches = node.get('cpeMatch') if isinstance(node, dict) else None
                if not isinstance(cpe_matches, list):
                    continue
                for match in cpe_matches:
                    if len(products) >= 50:
                        break
                    if not isinstance(match, dict):
                        continue
                    crit = (match.get('criteria') or '').strip()
                    if not crit:
                        continue
                    bounds = []
                    for bk, label in (
                        ('versionStartIncluding', '>='),
                        ('versionStartExcluding', '>'),
                        ('versionEndIncluding', '<='),
                        ('versionEndExcluding', '<'),
                    ):
                        if match.get(bk):
                            bounds.append(f'{label}{match[bk]}')
                    label = f"{crit} ({', '.join(bounds)})" if bounds else crit
                    if match.get('vulnerable') is False:
                        label = f'适用环境：{label}'
                    products.append(label)

    pav = affected.get('pav')
    if isinstance(pav, str) and pav.strip() and not EMPTY_PAV_RE.match(pav.strip()):
        notes.append('来源包含受影响产品/版本清单（PAV）')
    elif isinstance(pav, (list, dict)) and _has_text(pav):
        notes.append('来源包含受影响产品/版本清单（PAV）')

    deduped = list(dict.fromkeys(products))[:50]
    return {
        'has_data': bool(deduped or notes),
        'products': deduped,
        'notes': notes,
    }


def _extract_remediation(remediation):
    if not isinstance(remediation, dict):
        return None
    text = (remediation.get('text') or '').strip()
    patch_name = (remediation.get('patch_name') or '').strip()
    patch_desc = (remediation.get('patch_description') or '').strip()
    if not (text or patch_name or patch_desc):
        return None
    return {
        'text': text or None,
        'patch_name': patch_name or None,
        'patch_description': patch_desc or None,
    }


def _extract_reference_links(raw_links):
    links = []
    seen = set()
    if not isinstance(raw_links, list):
        return links
    for item in raw_links[:100]:
        if not isinstance(item, dict):
            continue
        url = _sanitize_url(item.get('url'))
        if not url or url in seen:
            continue
        seen.add(url)
        tags = item.get('tags') if isinstance(item.get('tags'), list) else []
        links.append({
            'url': url,
            'source': (item.get('source') or '').strip() or None,
            'tags': [str(tag) for tag in tags if str(tag).strip()][:10],
        })
    return links


def _format_rating(row: dict) -> dict:
    return {
        'source': row.get('source'),
        'rating_kind': row.get('rating_kind'),
        'assessor': row.get('assessor') or row.get('source') or '未知',
        'metric_role': row.get('metric_role'),
        'cvss_version': row.get('cvss_version'),
        'level': row.get('level') or 'unknown',
        'raw_level': row.get('raw_level'),
        'score': _to_float(row.get('score')),
        'vector': row.get('vector'),
        'searchable': bool(row.get('searchable', True)),
    }


def _hydrate_list_items(cur, schema_id, subject_rows: list) -> list:
    """Hydrate page subjects with display names, available sources, published dates, and distinct searchable ratings."""
    if not subject_rows:
        return []

    linked_ids = [r['vulnerability_id'] for r in subject_rows if r.get('vulnerability_id') is not None]
    unlinked_ids = [r['record_id'] for r in subject_rows if r.get('vulnerability_id') is None and r.get('record_id') is not None]

    records_by_subject = {}
    ratings_by_subject = {}

    if linked_ids:
        q_recs = pg_sql.SQL("""
            SELECT r.id, r.vulnerability_id, v.cve_id, r.source, r.source_record_id,
                   r.association_status, r.title, r.published_at, r.source_dates,
                   r.extra->>'status' AS nvd_status
            FROM {s}.vulnerability_records r
            JOIN {s}.vulnerabilities v ON v.id = r.vulnerability_id
            WHERE r.vulnerability_id = ANY(%s)
            ORDER BY r.source ASC, r.source_record_id ASC
        """).format(s=schema_id)
        cur.execute(q_recs, (linked_ids,))
        for rec in cur.fetchall():
            key = ('v', rec['vulnerability_id'])
            records_by_subject.setdefault(key, []).append(rec)

        q_rats = pg_sql.SQL("""
            SELECT a.vulnerability_id, r.source, a.rating_kind, a.assessor, a.metric_role,
                   a.cvss_version, a.level, a.raw_level, a.score, a.vector, a.searchable
            FROM {s}.vulnerability_ratings a
            JOIN {s}.vulnerability_records r ON r.id = a.record_id
            WHERE a.vulnerability_id = ANY(%s)
              AND a.searchable = true
              AND NOT a.is_synthetic
              AND (r.source <> 'NVD' OR r.extra->>'status' IS DISTINCT FROM 'Rejected')
            ORDER BY r.source ASC, a.rating_kind ASC, a.ordinal ASC
        """).format(s=schema_id)
        cur.execute(q_rats, (linked_ids,))
        for rat in cur.fetchall():
            key = ('v', rat['vulnerability_id'])
            ratings_by_subject.setdefault(key, []).append(_format_rating(rat))

    if unlinked_ids:
        q_urecs = pg_sql.SQL("""
            SELECT r.id, r.vulnerability_id, NULL::text AS cve_id, r.source, r.source_record_id,
                   r.association_status, r.title, r.published_at, r.source_dates,
                   r.extra->>'status' AS nvd_status
            FROM {s}.vulnerability_records r
            WHERE r.id = ANY(%s)
        """).format(s=schema_id)
        cur.execute(q_urecs, (unlinked_ids,))
        for rec in cur.fetchall():
            key = ('r', rec['id'])
            records_by_subject.setdefault(key, []).append(rec)

        q_urats = pg_sql.SQL("""
            SELECT a.record_id, r.source, a.rating_kind, a.assessor, a.metric_role,
                   a.cvss_version, a.level, a.raw_level, a.score, a.vector, a.searchable
            FROM {s}.vulnerability_ratings a
            JOIN {s}.vulnerability_records r ON r.id = a.record_id
            WHERE a.record_id = ANY(%s)
              AND a.searchable = true
              AND NOT a.is_synthetic
              AND (r.source <> 'NVD' OR r.extra->>'status' IS DISTINCT FROM 'Rejected')
            ORDER BY a.rating_kind ASC, a.ordinal ASC
        """).format(s=schema_id)
        cur.execute(q_urats, (unlinked_ids,))
        for rat in cur.fetchall():
            key = ('r', rat['record_id'])
            ratings_by_subject.setdefault(key, []).append(_format_rating(rat))

    items = []
    for srow in subject_rows:
        vid = srow.get('vulnerability_id')
        rid = srow.get('record_id')
        skey = ('v', vid) if vid is not None else ('r', rid)
        recs = records_by_subject.get(skey, [])
        if not recs:
            continue

        active_recs = [
            r for r in recs
            if not (r['source'] == 'NVD' and r.get('nvd_status') == 'Rejected')
        ]
        has_rejected_record = len(active_recs) < len(recs)
        is_rejected = len(active_recs) == 0
        # Use active records for list summary so rejected NVD entries never pollute active sources/titles/dates.
        summary_recs = active_recs if active_recs else recs

        cve_id = srow.get('cve_id') or summary_recs[0].get('cve_id')
        # Prefer Chinese title from CNNVD/CNVD, then matched display_name, then NVD title
        zh_title = next(
            (r['title'].strip() for r in summary_recs if r['source'] in ('CNNVD', 'CNVD') and _has_text(r.get('title'))),
            None,
        )
        any_title = next((r['title'].strip() for r in summary_recs if _has_text(r.get('title'))), None)
        display_name = zh_title or (srow.get('display_name') or '').strip() or any_title or '未知'

        sources = sorted({r['source'] for r in summary_recs})
        pub_dates = map(_published_date, summary_recs)
        earliest_pub = min((value for value in pub_dates if value is not None), default=None)

        primary = summary_recs[0]
        subject_key = f'cve:{cve_id}' if cve_id else f"record:{primary['source']}:{primary['source_record_id']}"
        items.append({
            'subject_key': subject_key,
            'vulnerability_id': vid,
            'cve_id': cve_id,
            'primary_source': primary['source'],
            'primary_source_record_id': primary['source_record_id'],
            'display_name': display_name,
            'available_sources': sources,
            'ratings': [] if is_rejected else ratings_by_subject.get(skey, []),
            'matched_names': srow.get('matched_names') or [],
            'published_at': _to_iso(earliest_pub),
            'is_rejected': is_rejected,
            'has_rejected_record': has_rejected_record,
        })
    return items


def _handle_kb_error(exc: Exception):
    if isinstance(exc, KnowledgeBaseNotConfiguredError):
        return make_response(
            jsonify({
                'code': 'kb_not_configured',
                'message': '漏洞知识库尚未配置数据源连接，请联系管理员配置只读连接环境变量。',
            }),
            HTTP_SERVICE_UNAVAILABLE,
        )
    if isinstance(exc, KnowledgeBaseConnectionError):
        return make_response(
            jsonify({
                'code': 'kb_unavailable',
                'message': '漏洞知识库数据源连接失败或查询超时，请稍后重试。',
            }),
            HTTP_SERVICE_UNAVAILABLE,
        )
    raise exc


@knowledge_base_api.route('/v3/ws/<workspace_name>/knowledge_base', methods=['GET'])
def search_knowledge_base(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_access(workspace)

    raw_q = (request.args.get('q') or '').strip()
    if len(raw_q) > 200 or '\x00' in raw_q:
        abort(HTTP_BAD_REQUEST, 'Invalid search keyword')

    severity = _parse_severity()
    source = (request.args.get('source') or '').strip().upper() or None
    if source is not None and source not in SOURCES:
        abort(HTTP_BAD_REQUEST, 'source must be NVD, CNVD, or CNNVD')
    page, page_size = _parse_pagination()
    offset = (page - 1) * page_size

    try:
        with kb_read_cursor() as (cur, schema_id):
            id_kind, id_value = _detect_identifier(raw_q) if raw_q else (None, None)
            has_more = False
            total = None
            mode = 'browse'
            subject_rows = []

            if id_kind == 'cve':
                mode = 'cve_exact'
                sql = pg_sql.SQL("""
                    WITH matched AS (
                        SELECT v.id AS vulnerability_id, v.cve_id, MIN(r.id) AS record_id
                        FROM {s}.vulnerabilities v
                        JOIN {s}.vulnerability_records r ON r.vulnerability_id = v.id
                        WHERE v.cve_id = %s
                          AND (%s::text IS NULL OR (
                              r.source = %s
                              AND (r.source <> 'NVD' OR r.extra->>'status' IS DISTINCT FROM 'Rejected')
                          ))
                          AND (%s::text IS NULL OR EXISTS (
                              SELECT 1 FROM {s}.vulnerability_ratings a
                              JOIN {s}.vulnerability_records ar ON ar.id = a.record_id
                              WHERE a.vulnerability_id = v.id
                                AND a.searchable = true
                                AND a.level = %s
                                AND (%s::text IS NULL OR ar.source = %s)
                                AND (ar.source <> 'NVD' OR ar.extra->>'status' IS DISTINCT FROM 'Rejected')
                          ))
                        GROUP BY v.id, v.cve_id
                    ),
                    paged AS (
                        SELECT vulnerability_id, cve_id, record_id
                        FROM matched
                        ORDER BY vulnerability_id ASC
                        LIMIT %s OFFSET %s
                    ),
                    cnt AS (SELECT count(*) AS total_matches FROM matched)
                    SELECT cnt.total_matches, p.vulnerability_id, p.cve_id, p.record_id
                    FROM cnt
                    LEFT JOIN paged p ON true
                    ORDER BY p.vulnerability_id ASC
                """).format(s=schema_id)
                cur.execute(sql, (id_value, source, source, severity, severity, source, source,
                                  page_size + 1, offset))
                rows = cur.fetchall()
                total = int(rows[0]['total_matches']) if rows else 0
                real_rows = [r for r in rows if r['record_id'] is not None]
                has_more = len(real_rows) > page_size
                subject_rows = real_rows[:page_size]

            elif id_kind in ('CNVD', 'CNNVD'):
                mode = 'source_id_exact'
                sql = pg_sql.SQL("""
                    WITH matched AS (
                        SELECT r.vulnerability_id, v.cve_id, r.id AS record_id
                        FROM {s}.vulnerability_records r
                        LEFT JOIN {s}.vulnerabilities v ON v.id = r.vulnerability_id
                        WHERE r.source = %s AND r.source_record_id = %s
                          AND (%s::text IS NULL OR r.source = %s)
                          AND (%s::text IS NULL OR EXISTS (
                              SELECT 1 FROM {s}.vulnerability_ratings a
                              JOIN {s}.vulnerability_records ar ON ar.id = a.record_id
                              WHERE a.searchable = true
                                AND a.level = %s
                                  AND (%s::text IS NULL OR ar.source = %s)
                                AND (ar.source <> 'NVD' OR ar.extra->>'status' IS DISTINCT FROM 'Rejected')
                                AND (
                                    (r.vulnerability_id IS NOT NULL AND a.vulnerability_id = r.vulnerability_id)
                                    OR (r.vulnerability_id IS NULL AND a.record_id = r.id)
                                )
                          ))
                    ),
                    paged AS (
                        SELECT vulnerability_id, cve_id, record_id
                        FROM matched
                        ORDER BY record_id ASC
                        LIMIT %s OFFSET %s
                    ),
                    cnt AS (SELECT count(*) AS total_matches FROM matched)
                    SELECT cnt.total_matches, p.vulnerability_id, p.cve_id, p.record_id
                    FROM cnt
                    LEFT JOIN paged p ON true
                    ORDER BY p.record_id ASC
                """).format(s=schema_id)
                cur.execute(sql, (id_kind, id_value, source, source, severity, severity, source, source,
                                  page_size + 1, offset))
                rows = cur.fetchall()
                total = int(rows[0]['total_matches']) if rows else 0
                real_rows = [r for r in rows if r['record_id'] is not None]
                has_more = len(real_rows) > page_size
                subject_rows = real_rows[:page_size]

            elif raw_q:
                mode = 'name_alias'
                term = _normalize_name(raw_q)
                if not term:
                    abort(HTTP_BAD_REQUEST, 'Search keyword cannot be blank')
                escaped = _escape_like(term)
                prefix_pat = escaped + '%'
                contains_pat = '%' + escaped + '%'
                sql = pg_sql.SQL("""
                    WITH candidates AS (
                        SELECT n.record_id, n.ordinal, n.kind, n.original_text, 0 AS rank
                        FROM {s}.vulnerability_names n
                        WHERE n.search_key = %s
                        UNION ALL
                        SELECT n.record_id, n.ordinal, n.kind, n.original_text, 1 AS rank
                        FROM {s}.vulnerability_names n
                        WHERE n.search_key LIKE %s AND n.search_key <> %s
                        UNION ALL
                        SELECT n.record_id, n.ordinal, n.kind, n.original_text, 2 AS rank
                        FROM {s}.vulnerability_names n
                        WHERE n.search_key LIKE %s AND NOT starts_with(n.search_key, %s)
                    ),
                    grouped AS MATERIALIZED (
                        SELECT r.vulnerability_id,
                               MIN(c.rank) AS rank,
                               (array_agg(r.id ORDER BY c.rank, r.id, c.ordinal))[1] AS record_id,
                               (array_agg(c.original_text ORDER BY c.rank, r.id, c.ordinal))[1] AS display_name,
                               jsonb_agg(
                                   jsonb_build_object(
                                       'source', r.source,
                                       'source_record_id', r.source_record_id,
                                       'kind', c.kind,
                                       'original_text', c.original_text,
                                       'match_type', (ARRAY['exact', 'prefix', 'substring'])[c.rank + 1]
                                   )
                                   ORDER BY c.rank, r.id, c.ordinal
                               ) AS matched_names
                        FROM candidates c
                        JOIN {s}.vulnerability_records r ON r.id = c.record_id
                        WHERE (r.source <> 'NVD' OR r.extra->>'status' IS DISTINCT FROM 'Rejected')
                          AND (%s::text IS NULL OR r.source = %s)
                          AND (%s::text IS NULL OR EXISTS (
                              SELECT 1 FROM {s}.vulnerability_ratings a
                              JOIN {s}.vulnerability_records ar ON ar.id = a.record_id
                              WHERE a.searchable = true
                                AND a.level = %s
                                AND (%s::text IS NULL OR ar.source = %s)
                                AND (ar.source <> 'NVD' OR ar.extra->>'status' IS DISTINCT FROM 'Rejected')
                                AND (
                                    (r.vulnerability_id IS NOT NULL AND a.vulnerability_id = r.vulnerability_id)
                                    OR (r.vulnerability_id IS NULL AND a.record_id = r.id)
                                )
                          ))
                        GROUP BY r.vulnerability_id, CASE WHEN r.vulnerability_id IS NULL THEN r.id END
                    ),
                    paged AS (
                        SELECT g.rank, g.vulnerability_id, v.cve_id, g.record_id, g.display_name, g.matched_names
                        FROM grouped g
                        LEFT JOIN {s}.vulnerabilities v ON v.id = g.vulnerability_id
                        ORDER BY g.rank ASC, g.record_id ASC
                        LIMIT %s OFFSET %s
                    ),
                    cnt AS (SELECT count(*) AS total_matches FROM grouped)
                    SELECT cnt.total_matches, p.vulnerability_id, p.cve_id, p.record_id, p.display_name, p.matched_names
                    FROM cnt
                    LEFT JOIN paged p ON true
                    ORDER BY p.rank ASC, p.record_id ASC
                """).format(s=schema_id)
                cur.execute(
                    sql,
                    (term, prefix_pat, term, contains_pat, term, source, source,
                     severity, severity, source, source, page_size + 1, offset),
                )
                rows = cur.fetchall()
                total = int(rows[0]['total_matches']) if rows else 0
                real_rows = [r for r in rows if r['record_id'] is not None]
                has_more = len(real_rows) > page_size
                subject_rows = real_rows[:page_size]

            elif severity:
                mode = 'severity_only'
                # Index-order streaming over vulnerability_ratings(searchable, level, record_id)
                # with lateral anti-join to emit each confirmed CVE once with stable cross-page ordering.
                sql = pg_sql.SQL("""
                    WITH candidate AS (
                        SELECT DISTINCT ON (a.record_id) a.record_id, a.vulnerability_id
                        FROM {s}.vulnerability_ratings a
                        JOIN {s}.vulnerability_records r ON r.id = a.record_id
                        WHERE a.searchable = true
                          AND a.level = %s
                          AND (%s::text IS NULL OR r.source = %s)
                          AND (r.source <> 'NVD' OR r.extra->>'status' IS DISTINCT FROM 'Rejected')
                        ORDER BY a.record_id ASC
                    ), deduped AS (
                        SELECT c.vulnerability_id, c.record_id
                        FROM candidate c
                        LEFT JOIN LATERAL (
                            SELECT true AS present
                            FROM {s}.vulnerability_ratings p
                            JOIN {s}.vulnerability_records pr ON pr.id = p.record_id
                            WHERE c.vulnerability_id IS NOT NULL
                              AND p.searchable = true
                              AND p.level = %s
                              AND (%s::text IS NULL OR pr.source = %s)
                              AND p.vulnerability_id = c.vulnerability_id
                              AND p.record_id < c.record_id
                              AND (pr.source <> 'NVD' OR pr.extra->>'status' IS DISTINCT FROM 'Rejected')
                            LIMIT 1
                        ) prior ON true
                        WHERE prior.present IS NULL
                        ORDER BY c.record_id ASC
                        LIMIT %s OFFSET %s
                    )
                    SELECT d.vulnerability_id, v.cve_id, d.record_id
                    FROM deduped d
                    LEFT JOIN {s}.vulnerabilities v ON v.id = d.vulnerability_id
                    ORDER BY d.record_id ASC
                """).format(s=schema_id)
                cur.execute(sql, (severity, source, source, severity, source, source, page_size + 1, offset))
                rows = cur.fetchall()
                has_more = len(rows) > page_size
                subject_rows = rows[:page_size]

            elif source:
                # Page over source records, retaining one result per linked vulnerability.
                sql = pg_sql.SQL("""
                    SELECT r.vulnerability_id, v.cve_id, r.id AS record_id
                    FROM {s}.vulnerability_records r
                    LEFT JOIN {s}.vulnerabilities v ON v.id = r.vulnerability_id
                    WHERE r.source = %s
                      AND (r.source <> 'NVD' OR r.extra->>'status' IS DISTINCT FROM 'Rejected')
                      AND NOT EXISTS (
                          SELECT 1 FROM {s}.vulnerability_records later
                          WHERE later.vulnerability_id = r.vulnerability_id
                            AND later.source = r.source AND later.id > r.id
                            AND (later.source <> 'NVD' OR later.extra->>'status' IS DISTINCT FROM 'Rejected')
                      )
                    ORDER BY r.id DESC
                    LIMIT %s OFFSET %s
                """).format(s=schema_id)
                cur.execute(sql, (source, page_size + 1, offset))
                rows = cur.fetchall()
                has_more = len(rows) > page_size
                subject_rows = rows[:page_size]

            else:
                mode = 'browse'
                # Fast stable browse over confirmed CVE subjects ordered by id DESC (no full 500k scan).
                sql = pg_sql.SQL("""
                    SELECT v.id AS vulnerability_id, v.cve_id,
                           (SELECT MIN(r.id) FROM {s}.vulnerability_records r WHERE r.vulnerability_id = v.id) AS record_id
                    FROM {s}.vulnerabilities v
                    WHERE EXISTS (
                        SELECT 1 FROM {s}.vulnerability_records r
                        WHERE r.vulnerability_id = v.id
                          AND (r.source <> 'NVD' OR r.extra->>'status' IS DISTINCT FROM 'Rejected')
                    )
                    ORDER BY v.id DESC
                    LIMIT %s OFFSET %s
                """).format(s=schema_id)
                cur.execute(sql, (page_size + 1, offset))
                rows = cur.fetchall()
                has_more = len(rows) > page_size
                subject_rows = rows[:page_size]

            items = _hydrate_list_items(cur, schema_id, subject_rows)
    except (KnowledgeBaseNotConfiguredError, KnowledgeBaseConnectionError) as exc:
        return _handle_kb_error(exc)

    return make_response(
        jsonify({
            'mode': mode,
            'query': raw_q,
            'severity': severity,
            'source': source,
            'page': page,
            'page_size': page_size,
            'has_more': has_more,
            'total': total,
            'count': len(items),
            'items': items,
        }),
        HTTP_OK,
    )


@knowledge_base_api.route('/v3/ws/<workspace_name>/knowledge_base/detail', methods=['GET'])
def get_knowledge_base_detail(workspace_name):
    workspace = get_workspace(workspace_name)
    require_workspace_access(workspace)

    raw_cve = (request.args.get('cve') or '').strip()
    raw_source = (request.args.get('source') or '').strip().upper()
    raw_source_record_id = (request.args.get('source_record_id') or '').strip()

    if raw_cve and (raw_source or raw_source_record_id):
        abort(HTTP_BAD_REQUEST, 'Provide either cve or (source + source_record_id), not both')
    if not raw_cve and not (raw_source and raw_source_record_id):
        abort(HTTP_BAD_REQUEST, 'Either cve or (source and source_record_id) is required')

    if raw_cve:
        if not CVE_RE.match(raw_cve):
            abort(HTTP_BAD_REQUEST, 'Invalid CVE identifier format')
        cve_norm = raw_cve.upper()
    else:
        if raw_source not in SOURCES:
            abort(HTTP_BAD_REQUEST, 'source must be NVD, CNVD, or CNNVD')
        if '\x00' in raw_source_record_id or len(raw_source_record_id) > 128:
            abort(HTTP_BAD_REQUEST, 'Invalid source_record_id')

    try:
        with kb_read_cursor() as (cur, schema_id):
            if raw_cve:
                sql = pg_sql.SQL("""
                    SELECT v.id AS subject_id, v.cve_id AS detail_cve_id,
                           r.id, r.source, r.source_record_id, r.association_status,
                           r.title, r.descriptions, r.severity, r.affected, r.remediation,
                           r.reference_links, r.published_at, r.source_dates, r.imported_at,
                           r.extra->>'status' AS nvd_status
                    FROM {s}.vulnerabilities v
                    JOIN {s}.vulnerability_records r ON r.vulnerability_id = v.id
                    WHERE v.cve_id = %s
                    ORDER BY r.source ASC, r.source_record_id ASC
                """).format(s=schema_id)
                cur.execute(sql, (cve_norm,))
                rows = cur.fetchall()
            else:
                sql = pg_sql.SQL("""
                    WITH target AS (
                        SELECT r.id, r.vulnerability_id, v.cve_id
                        FROM {s}.vulnerability_records r
                        LEFT JOIN {s}.vulnerabilities v ON v.id = r.vulnerability_id
                        WHERE r.source = %s AND r.source_record_id = %s
                    )
                    SELECT target.vulnerability_id AS subject_id, target.cve_id AS detail_cve_id,
                           r.id, r.source, r.source_record_id, r.association_status,
                           r.title, r.descriptions, r.severity, r.affected, r.remediation,
                           r.reference_links, r.published_at, r.source_dates, r.imported_at,
                           r.extra->>'status' AS nvd_status
                    FROM target
                    JOIN {s}.vulnerability_records r ON
                        (target.cve_id IS NOT NULL AND r.vulnerability_id = target.vulnerability_id)
                        OR (target.cve_id IS NULL AND r.id = target.id)
                    ORDER BY r.source ASC, r.source_record_id ASC
                """).format(s=schema_id)
                cur.execute(sql, (raw_source, raw_source_record_id))
                rows = cur.fetchall()

            if not rows:
                abort(HTTP_NOT_FOUND, 'Knowledge base record not found')

            record_ids = [r['id'] for r in rows]

            # Load separate ratings per source record
            q_ratings = pg_sql.SQL("""
                SELECT a.record_id, r.source, a.rating_kind, a.assessor, a.metric_role,
                       a.cvss_version, a.level, a.raw_level, a.score, a.vector, a.searchable
                FROM {s}.vulnerability_ratings a
                JOIN {s}.vulnerability_records r ON r.id = a.record_id
                WHERE a.record_id = ANY(%s) AND NOT a.is_synthetic
                ORDER BY a.record_id ASC, a.rating_kind ASC, a.ordinal ASC
            """).format(s=schema_id)
            cur.execute(q_ratings, (record_ids,))
            ratings_by_rec = {}
            for rat in cur.fetchall():
                ratings_by_rec.setdefault(rat['record_id'], []).append(_format_rating(rat))

            # Load aliases / cisa names per source record
            q_names = pg_sql.SQL("""
                SELECT record_id, kind, original_text
                FROM {s}.vulnerability_names
                WHERE record_id = ANY(%s) AND kind IN ('alias', 'cisa_name')
                ORDER BY record_id ASC, ordinal ASC
            """).format(s=schema_id)
            cur.execute(q_names, (record_ids,))
            aliases_by_rec = {}
            for n in cur.fetchall():
                aliases_by_rec.setdefault(n['record_id'], []).append({
                    'kind': n['kind'],
                    'text': n['original_text'],
                })

    except (KnowledgeBaseNotConfiguredError, KnowledgeBaseConnectionError) as exc:
        return _handle_kb_error(exc)

    subject_id = rows[0]['subject_id']
    detail_cve_id = rows[0]['detail_cve_id']
    sources_detail = []
    for rec in rows:
        zh_desc, fallback_desc, fallback_lang, all_descs = _extract_descriptions(
            rec.get('descriptions'), rec['source']
        )
        affected_summary = _extract_affected_summary(rec.get('affected'))
        remediation = _extract_remediation(rec.get('remediation'))
        ref_links = _extract_reference_links(rec.get('reference_links'))
        rec_ratings = ratings_by_rec.get(rec['id'], [])
        is_rejected = rec['source'] == 'NVD' and rec.get('nvd_status') == 'Rejected'

        raw_dates = rec.get('source_dates') if isinstance(rec.get('source_dates'), dict) else {}
        source_dates = {
            str(k): str(v) for k, v in raw_dates.items() if v is not None and str(v).strip()
        }

        sources_detail.append({
            'source': rec['source'],
            'source_record_id': rec['source_record_id'],
            'association_status': rec['association_status'],
            'record_status': 'rejected' if is_rejected else 'active',
            'title': (rec.get('title') or '').strip() or None,
            'aliases': aliases_by_rec.get(rec['id'], []),
            'zh_description': zh_desc,
            'fallback_description': fallback_desc,
            'fallback_lang': fallback_lang,
            'descriptions': all_descs,
            'published_at': _to_iso(rec.get('published_at') or _published_date(rec)),
            'source_dates': source_dates,
            'imported_at': _to_iso(rec.get('imported_at')),
            'ratings': rec_ratings,
            'affected': affected_summary,
            'remediation': remediation,
            'reference_links': ref_links,
            'field_status': {
                'title': 'source_reported' if _has_text(rec.get('title')) else 'unknown',
                'description': 'source_reported' if bool(zh_desc or fallback_desc) else 'unknown',
                'affected': 'source_reported' if affected_summary['has_data'] else 'unknown',
                'severity': 'source_reported' if any(
                    r['level'] != 'unknown' for r in rec_ratings
                ) else 'unknown',
                'score': 'source_reported' if any(r['score'] is not None for r in rec_ratings) else 'unknown',
                'remediation': 'source_reported' if remediation is not None else 'unknown',
                'reference_links': 'source_reported' if bool(ref_links) else 'unknown',
            },
        })

    present_sources = {s['source'] for s in sources_detail}
    return make_response(
        jsonify({
            'vulnerability_id': subject_id,
            'cve_id': detail_cve_id,
            'missing_sources': [s for s in SOURCES if s not in present_sources] if detail_cve_id else None,
            'has_rejected_record': any(s['record_status'] == 'rejected' for s in sources_detail),
            'records': sources_detail,
        }),
        HTTP_OK,
    )


# ---------------------------------------------------------------------------
# Admin-only NVD incremental sync management endpoints
# Strictly global-admin + CSRF protected; web server NEVER touches KB write credentials.
# ---------------------------------------------------------------------------

def _require_csrf_token(payload: dict):
    token = request.headers.get('X-CSRFToken') or request.headers.get('X-CSRF-Token')
    if not token and isinstance(payload, dict):
        token = payload.get('csrf_token')
    try:
        validate_csrf(token)
    except ValidationError:
        abort(HTTP_FORBIDDEN, 'Invalid or missing CSRF token')


def _read_kb_nvd_count():
    """Read local NVD record count via the strictly read-only KB connection."""
    if not is_kb_configured():
        return None
    try:
        with kb_read_cursor() as (cur, schema_id):
            cur.execute(
                pg_sql.SQL("SELECT count(*) AS total FROM {s}.vulnerability_records WHERE source = 'NVD'").format(
                    s=schema_id
                )
            )
            row = cur.fetchone()
            return int(row['total']) if row else 0
    except (KnowledgeBaseNotConfiguredError, KnowledgeBaseConnectionError):
        return None


def _parse_start_point(raw_value):
    """Accept YYYY-MM-DD or ISO-8601 UTC string and convert to timezone-aware UTC datetime."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        return None
    text = raw_value.strip()
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}', text):
        try:
            parsed_date = date.fromisoformat(text)
        except ValueError:
            return None
        return datetime.combine(parsed_date, time.min, tzinfo=timezone.utc)
    return parse_utc_instant(text)


def _serialize_nvd_sync_state(state: NvdSyncState, *, lock_held: bool, nvd_count=None) -> dict:
    effective_status = state.last_status
    if effective_status == NvdSyncState.STATUS_RUNNING and not lock_held:
        effective_status = NvdSyncState.STATUS_INTERRUPTED
    is_active = bool(lock_held or effective_status == NvdSyncState.STATUS_QUEUED)
    return {
        'enabled': bool(state.enabled),
        'initial_start': _to_iso(state.initial_start),
        'watermark': _to_iso(state.watermark),
        'sync_interval_hours': int(state.sync_interval_hours or 6),
        'next_run_at': _to_iso(state.next_run_at),
        'last_started_at': _to_iso(state.last_started_at),
        'last_success_at': _to_iso(state.last_success_at),
        'last_finished_at': _to_iso(state.last_finished_at),
        'last_status': effective_status,
        'last_trigger': state.last_trigger,
        'last_error': state.last_error,
        'last_result': state.last_result if isinstance(state.last_result, dict) else {},
        'api_key_configured': bool(state.api_key_configured),
        'kb_read_configured': is_kb_configured(),
        'nvd_record_count': nvd_count,
        'is_running': is_active,
        'updated_at': _to_iso(state.updated_at),
    }


@knowledge_base_api.route('/v3/vulnguard/knowledge_base/nvd_sync', methods=['GET'])
def get_nvd_sync_status():
    require_global_admin()
    state = ensure_nvd_sync_state()
    lock_held = is_nvd_sync_lock_held()
    nvd_count = _read_kb_nvd_count()
    resp = make_response(
        jsonify(_serialize_nvd_sync_state(state, lock_held=lock_held, nvd_count=nvd_count)),
        HTTP_OK,
    )
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@knowledge_base_api.route('/v3/vulnguard/knowledge_base/nvd_sync', methods=['PUT'])
def update_nvd_sync_config():
    require_global_admin()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        abort(HTTP_BAD_REQUEST, 'JSON request body is required')
    _require_csrf_token(payload)

    if 'api_key' in payload and payload.get('api_key'):
        abort(HTTP_BAD_REQUEST, 'NVD API Key must be configured via worker environment or secret file')

    now = datetime.now(timezone.utc)
    ensure_nvd_sync_state()
    state = (
        db.session.query(NvdSyncState)
        .filter(NvdSyncState.id == 1)
        .with_for_update()
        .first()
    )

    previously_enabled = bool(state.enabled)
    new_enabled = bool(payload['enabled']) if 'enabled' in payload else previously_enabled

    new_interval = state.sync_interval_hours or 6
    if 'sync_interval_hours' in payload and payload['sync_interval_hours'] is not None:
        try:
            new_interval = int(payload['sync_interval_hours'])
        except (TypeError, ValueError):
            abort(HTTP_BAD_REQUEST, 'sync_interval_hours must be an integer between 1 and 168')
        if not 1 <= new_interval <= 168:
            abort(HTTP_BAD_REQUEST, 'sync_interval_hours must be an integer between 1 and 168')

    new_initial_start = state.initial_start
    if 'initial_start' in payload and state.watermark is None:
        raw_start = payload.get('initial_start')
        if raw_start in (None, ''):
            if new_enabled:
                abort(HTTP_BAD_REQUEST, 'Enabling NVD auto-sync requires an initial_start date')
            new_initial_start = None
        else:
            parsed_start = _parse_start_point(raw_start)
            if parsed_start is None:
                abort(HTTP_BAD_REQUEST, 'Invalid initial_start date format (expected YYYY-MM-DD or ISO-8601 UTC)')
            if parsed_start >= now - NVD_SYNC_OVERLAP:
                abort(HTTP_BAD_REQUEST, 'initial_start must precede the current cutoff (UTC now minus 15 minutes)')
            new_initial_start = parsed_start

    if new_enabled and new_initial_start is None:
        abort(HTTP_BAD_REQUEST, 'Enabling NVD auto-sync requires an initial_start date')

    state.enabled = new_enabled
    state.initial_start = new_initial_start
    state.sync_interval_hours = new_interval
    if new_enabled and not previously_enabled:
        state.next_run_at = now
    state.updated_by_id = getattr(current_user, 'id', None)
    state.updated_at = now
    db.session.commit()

    lock_held = is_nvd_sync_lock_held()
    resp = make_response(
        jsonify(_serialize_nvd_sync_state(state, lock_held=lock_held, nvd_count=_read_kb_nvd_count())),
        HTTP_OK,
    )
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@knowledge_base_api.route('/v3/vulnguard/knowledge_base/nvd_sync/trigger', methods=['POST'])
def trigger_nvd_sync():
    require_global_admin()
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        abort(HTTP_BAD_REQUEST, 'Invalid JSON payload')
    _require_csrf_token(payload)

    now = datetime.now(timezone.utc)
    ensure_nvd_sync_state()
    state = (
        db.session.query(NvdSyncState)
        .filter(NvdSyncState.id == 1)
        .with_for_update()
        .first()
    )

    if state.initial_start is None:
        abort(HTTP_BAD_REQUEST, 'Configure and save initial_start before triggering NVD sync')

    lock_held = is_nvd_sync_lock_held()
    recently_queued = (
        state.last_status == NvdSyncState.STATUS_QUEUED
        and state.updated_at is not None
        and (now - state.updated_at) < timedelta(minutes=5)
    )
    if lock_held or recently_queued:
        abort(HTTP_CONFLICT, 'An NVD sync run is already queued or in progress')

    state.last_status = NvdSyncState.STATUS_QUEUED
    state.last_trigger = 'manual'
    state.last_error = None
    state.updated_by_id = getattr(current_user, 'id', None)
    state.updated_at = now
    db.session.commit()

    try:
        from faraday.server.tasks import run_nvd_sync_task  # pylint: disable=import-outside-toplevel
        run_nvd_sync_task.delay(manual=True, catch_up=True)
    except Exception:
        state.last_status = NvdSyncState.STATUS_FAILED
        state.last_error = '后台任务队列不可用，未能提交 NVD 同步任务'
        state.last_finished_at = datetime.now(timezone.utc)
        db.session.commit()
        abort(HTTP_SERVICE_UNAVAILABLE, 'Background task queue is unavailable')

    resp = make_response(
        jsonify(_serialize_nvd_sync_state(state, lock_held=False, nvd_count=_read_kb_nvd_count())),
        HTTP_ACCEPTED,
    )
    resp.headers['Cache-Control'] = 'no-store'
    return resp
