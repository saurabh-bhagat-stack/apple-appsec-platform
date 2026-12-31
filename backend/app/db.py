"""Persistence + core helpers — the foundation layer of the backend.

Everything that touches the SQLite database, the on-disk assessment tree, and the few
process-wide primitives lives here: path constants, the connection factory, schema creation +
additive migrations, id/time helpers, content hashing, and the SSE event fan-out (`emit`).

This module imports nothing from the rest of the app, so every other module (and `main`) can
import it without a cycle. `main` re-exports these names, so `from backend.app.main import conn,
now, ASSESS, ...` keeps working.
"""
from __future__ import annotations
import asyncio, hashlib, json, os, sqlite3, uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = Path(os.getenv('APPLE_APPSEC_DATA', ROOT / 'data'))   # default: alongside the app, not in ~/Library
DB = DATA / 'app.db'
ASSESS = DATA / 'assessments'
EVENTS: dict[str, asyncio.Queue] = {}                        # assessment_id -> live SSE queue
DATA.mkdir(parents=True, exist_ok=True)
ASSESS.mkdir(parents=True, exist_ok=True)


class _Conn(sqlite3.Connection):
    # sqlite3's own context manager commits/rolls back but never closes; close on exit so long
    # agent runs (many short transactions) don't leak file descriptors.
    def __exit__(self, *a):
        try:
            return super().__exit__(*a)
        finally:
            self.close()


def conn():
    c = sqlite3.connect(DB, factory=_Conn)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    return c


def _ensure_col(c, table, col, decl):
    if col not in [r[1] for r in c.execute(f'PRAGMA table_info({table})')]:
        c.execute(f'ALTER TABLE {table} ADD COLUMN {col} {decl}')


def init_db():
    """Create the schema if absent and apply additive, backward-compatible column migrations."""
    with conn() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY,name TEXT,environment TEXT,status TEXT,model TEXT,transport TEXT,created_at TEXT,updated_at TEXT,scope_version INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY,assessment_id TEXT,type TEXT,path TEXT,sha256 TEXT,size INTEGER,platform TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY,assessment_id TEXT,url TEXT,host TEXT,base_path TEXT,kind TEXT,source TEXT,decision TEXT DEFAULT 'unconfirmed');
        CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,assessment_id TEXT,status TEXT,phase TEXT,current_objective TEXT,created_at TEXT,updated_at TEXT);
        CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY,assessment_id TEXT,kind TEXT,summary TEXT,path TEXT,sha256 TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS hypotheses(id TEXT PRIMARY KEY,assessment_id TEXT,class TEXT,claim TEXT,status TEXT,reason TEXT,created_at TEXT,updated_at TEXT);
        CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY,assessment_id TEXT,title TEXT,severity TEXT,status TEXT,description TEXT,evidence_ids TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,assessment_id TEXT,type TEXT,summary TEXT,payload TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS app_config(key TEXT PRIMARY KEY,value TEXT);
        ''')
        _ensure_col(c, 'assessments', 'capability_profile', "TEXT DEFAULT 'internal_disposable_uat'")
        _ensure_col(c, 'assessments', 'provider', "TEXT DEFAULT 'ollama'")   # which model provider the run uses
        _ensure_col(c, 'assessments', 'scope_hosts', "TEXT DEFAULT ''")      # pre-authorized in-scope host allowlist (JSON)
        _ensure_col(c, 'assessments', 'platform', "TEXT DEFAULT 'ios'")       # ios | macos (macos track reserved)
        _ensure_col(c, 'assessments', 'mode', "TEXT DEFAULT ''")             # static | on_device | full_live (assessment depth)
        _ensure_col(c, 'assessments', 'effective_mode', "TEXT DEFAULT ''")   # current mode after any bypass fall-through (<= mode)
        for _col in ('facts', 'evidence_ids', 'target_id', 'severity', 'title'):
            _ensure_col(c, 'hypotheses', _col, 'TEXT')


def now():
    return datetime.now(timezone.utc).isoformat()


def uid(prefix):
    return f"{prefix}-{uuid.uuid4()}"


def rowdict(r):
    return dict(r) if r else None


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()


def emit(aid, typ, summary, payload=None):
    """Persist an event and push it to the assessment's live SSE queue (best-effort)."""
    with conn() as c:
        c.execute('INSERT INTO events(assessment_id,type,summary,payload,created_at) VALUES(?,?,?,?,?)',
                  (aid, typ, summary, json.dumps(payload or {}), now()))
    q = EVENTS.setdefault(aid, asyncio.Queue())
    try:
        q.put_nowait({'type': typ, 'summary': summary, 'payload': payload or {}, 'timestamp': now()})
    except Exception:
        pass


init_db()
