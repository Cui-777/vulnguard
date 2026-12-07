"""
Isolated read-only PostgreSQL connector for the VulnGuard Vulnerability Knowledge Base.

Reads connection parameters solely from environment variables or a mounted password file
(never hardcoded or logged). All connections default to read-only and all queries execute
inside REPEATABLE READ READ ONLY transactions with connect & statement timeouts, even when
the configured deployment account is an existing PostgreSQL administrator account.
"""
import logging
import os
import re
from contextlib import contextmanager

import psycopg2
from psycopg2 import extensions as pg_ext
from psycopg2 import sql as pg_sql
from psycopg2.extras import RealDictCursor

logger = logging.getLogger(__name__)

SCHEMA_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


class KnowledgeBaseNotConfiguredError(RuntimeError):
    """Raised when no knowledge base PostgreSQL connection is configured."""


class KnowledgeBaseConnectionError(RuntimeError):
    """Raised when connecting to or querying the knowledge base fails."""


def _parse_int_env(name: str, default: int, min_val: int, max_val: int) -> int:
    raw = (os.environ.get(name) or '').strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(min_val, min(max_val, val))


def _resolve_kb_password() -> str:
    """Resolve KB password from VULNGUARD_KB_PASSWORD_FILE (preferred) or VULNGUARD_KB_PASSWORD."""
    password_file = (os.environ.get('VULNGUARD_KB_PASSWORD_FILE') or '').strip()
    if password_file:
        try:
            with open(password_file, 'r', encoding='utf-8') as fh:
                return fh.read().rstrip('\r\n')
        except OSError as exc:
            # Never log file path or secret contents.
            logger.warning('Knowledge base password file could not be read (%s)', exc.__class__.__name__)
            raise KnowledgeBaseConnectionError('Knowledge base credential file is unavailable') from exc
    return os.environ.get('VULNGUARD_KB_PASSWORD') or ''


def get_kb_schema() -> str:
    schema = (os.environ.get('VULNGUARD_KB_SCHEMA') or 'vuln').strip()
    if not SCHEMA_NAME_RE.match(schema):
        raise KnowledgeBaseNotConfiguredError('Invalid knowledge base schema name')
    return schema


def is_kb_configured() -> bool:
    if (os.environ.get('VULNGUARD_KB_DSN') or '').strip():
        return True
    host = (os.environ.get('VULNGUARD_KB_HOST') or '').strip()
    user = (os.environ.get('VULNGUARD_KB_USER') or '').strip()
    return bool(host and user)


def _connect():
    if not is_kb_configured():
        raise KnowledgeBaseNotConfiguredError('Knowledge base database is not configured')

    connect_timeout = _parse_int_env('VULNGUARD_KB_CONNECT_TIMEOUT', 5, 1, 30)
    dsn = (os.environ.get('VULNGUARD_KB_DSN') or '').strip()
    try:
        if dsn:
            conn = psycopg2.connect(dsn, connect_timeout=connect_timeout)
        else:
            password = _resolve_kb_password()
            kwargs = {
                'host': (os.environ.get('VULNGUARD_KB_HOST') or '').strip(),
                'port': _parse_int_env('VULNGUARD_KB_PORT', 5432, 1, 65535),
                'dbname': (os.environ.get('VULNGUARD_KB_DBNAME') or 'vulnerability_agent').strip(),
                'user': (os.environ.get('VULNGUARD_KB_USER') or '').strip(),
                'password': password,
                'connect_timeout': connect_timeout,
                'options': '-c default_transaction_read_only=on',
            }
            sslmode = (os.environ.get('VULNGUARD_KB_SSLMODE') or '').strip()
            if sslmode:
                kwargs['sslmode'] = sslmode
            conn = psycopg2.connect(**kwargs)
        # Enforce read-only default at session level for both DSN and discrete configs.
        conn.set_session(
            isolation_level=pg_ext.ISOLATION_LEVEL_REPEATABLE_READ,
            readonly=True,
            autocommit=False,
        )
        return conn
    except psycopg2.Error as exc:
        # Never log DSN, host credentials, or raw connection string.
        logger.warning('Knowledge base connection failed (%s)', exc.__class__.__name__)
        raise KnowledgeBaseConnectionError('Knowledge base database is currently unavailable') from exc


@contextmanager
def kb_read_cursor():
    """Yield a (cursor, schema_identifier) tuple inside a strict READ ONLY transaction."""
    schema = get_kb_schema()
    statement_timeout_ms = _parse_int_env('VULNGUARD_KB_STATEMENT_TIMEOUT_MS', 15000, 1000, 60000)
    conn = _connect()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute('SET TRANSACTION READ ONLY')
            cur.execute(
                pg_sql.SQL('SET LOCAL statement_timeout = {}').format(
                    pg_sql.Literal(statement_timeout_ms)
                )
            )
            yield cur, pg_sql.Identifier(schema)
    except psycopg2.Error as exc:
        logger.warning('Knowledge base query failed (%s)', exc.__class__.__name__)
        raise KnowledgeBaseConnectionError('Knowledge base query failed or timed out') from exc
    finally:
        try:
            conn.rollback()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Worker-only KB write connector & NVD API key resolution
# Strictly isolated from read-only VULNGUARD_KB_* query credentials.
# ---------------------------------------------------------------------------

def _read_secret_file(env_name: str, label: str) -> str:
    secret_file = (os.environ.get(env_name) or '').strip()
    if not secret_file:
        return ''
    try:
        with open(secret_file, 'r', encoding='utf-8') as fh:
            return fh.read().rstrip('\r\n')
    except OSError as exc:
        logger.warning('Knowledge base %s file could not be read (%s)', label, exc.__class__.__name__)
        raise KnowledgeBaseConnectionError(f'Knowledge base {label} file is unavailable') from exc


def get_kb_write_schema() -> str:
    schema = (
        os.environ.get('VULNGUARD_KB_WRITE_SCHEMA')
        or os.environ.get('VULNGUARD_KB_SCHEMA')
        or 'vuln'
    ).strip()
    if not SCHEMA_NAME_RE.match(schema):
        raise KnowledgeBaseNotConfiguredError('Invalid knowledge base write schema name')
    return schema


def is_kb_write_configured() -> bool:
    if (os.environ.get('VULNGUARD_KB_WRITE_DSN') or '').strip():
        return True
    host = (os.environ.get('VULNGUARD_KB_WRITE_HOST') or '').strip()
    user = (os.environ.get('VULNGUARD_KB_WRITE_USER') or '').strip()
    return bool(host and user)


def is_nvd_api_key_configured() -> bool:
    """Return boolean only — never expose or log the actual key value."""
    key_file = (os.environ.get('VULNGUARD_NVD_API_KEY_FILE') or '').strip()
    if key_file:
        try:
            with open(key_file, 'r', encoding='utf-8') as fh:
                return bool(fh.read().strip())
        except OSError:
            return False
    return bool((os.environ.get('VULNGUARD_NVD_API_KEY') or '').strip())


def resolve_nvd_api_key():
    """Resolve optional NVD API key for worker outbound requests only; never logged."""
    if (os.environ.get('VULNGUARD_NVD_API_KEY_FILE') or '').strip():
        key = _read_secret_file('VULNGUARD_NVD_API_KEY_FILE', 'NVD API key').strip()
    else:
        key = (os.environ.get('VULNGUARD_NVD_API_KEY') or '').strip()
    if not key:
        return None
    if len(key) > 256 or any(not ('!' <= ch <= '~') for ch in key):
        raise KnowledgeBaseConnectionError('Invalid NVD API key format')
    return key


@contextmanager
def kb_write_connection():
    """Yield (conn, schema_identifier) for worker-only NVD incremental sync writes.

    Uses ONLY VULNGUARD_KB_WRITE_* credentials (never falls back to read-only KB vars)
    so query/web processes cannot accidentally write to the knowledge base.
    """
    if not is_kb_write_configured():
        raise KnowledgeBaseNotConfiguredError('Knowledge base write database is not configured')

    schema = get_kb_write_schema()
    connect_timeout = _parse_int_env('VULNGUARD_KB_WRITE_CONNECT_TIMEOUT', 10, 1, 60)
    statement_timeout_ms = _parse_int_env('VULNGUARD_KB_WRITE_STATEMENT_TIMEOUT_MS', 60000, 1000, 300000)
    dsn = (os.environ.get('VULNGUARD_KB_WRITE_DSN') or '').strip()
    try:
        if dsn:
            conn = psycopg2.connect(dsn, connect_timeout=connect_timeout)
        else:
            if (os.environ.get('VULNGUARD_KB_WRITE_PASSWORD_FILE') or '').strip():
                password = _read_secret_file('VULNGUARD_KB_WRITE_PASSWORD_FILE', 'write password')
            else:
                password = os.environ.get('VULNGUARD_KB_WRITE_PASSWORD') or ''
            kwargs = {
                'host': (os.environ.get('VULNGUARD_KB_WRITE_HOST') or '').strip(),
                'port': _parse_int_env('VULNGUARD_KB_WRITE_PORT', 5432, 1, 65535),
                'dbname': (os.environ.get('VULNGUARD_KB_WRITE_DBNAME') or 'vulnerability_agent').strip(),
                'user': (os.environ.get('VULNGUARD_KB_WRITE_USER') or '').strip(),
                'password': password,
                'connect_timeout': connect_timeout,
            }
            sslmode = (os.environ.get('VULNGUARD_KB_WRITE_SSLMODE') or '').strip()
            if sslmode:
                kwargs['sslmode'] = sslmode
            conn = psycopg2.connect(**kwargs)
        conn.autocommit = False
        with conn.cursor() as cur:
            cur.execute(
                pg_sql.SQL('SET statement_timeout = {}').format(
                    pg_sql.Literal(statement_timeout_ms)
                )
            )
        conn.commit()
    except KnowledgeBaseConnectionError:
        raise
    except psycopg2.Error as exc:
        logger.warning('Knowledge base write connection failed (%s)', exc.__class__.__name__)
        raise KnowledgeBaseConnectionError('Knowledge base write database is currently unavailable') from exc

    try:
        yield conn, pg_sql.Identifier(schema)
    except psycopg2.Error as exc:
        try:
            conn.rollback()
        except Exception:
            pass
        logger.warning('Knowledge base write query failed (%s)', exc.__class__.__name__)
        raise KnowledgeBaseConnectionError('Knowledge base write operation failed') from exc
    finally:
        try:
            conn.rollback()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
