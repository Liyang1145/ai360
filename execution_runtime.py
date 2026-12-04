"""Configured local SQLite authority for Core 0.3.

No implicit schema creation on a security request. Initialization must be an
explicit administrative step and must never import or replay JSONL.
"""
from __future__ import annotations

import os
from pathlib import Path

from sqlite_store import SQLiteSecurityStore, SecurityStoreError

DB_ENV = "AI360_SQLITE_DB"
_DEFAULT = Path("data") / "ai360_security.sqlite3"


def configured_path() -> Path:
    value = os.environ.get(DB_ENV)
    if value is not None and not value.strip():
        raise SecurityStoreError("empty SQLite database configuration")
    path = Path(value) if value is not None else _DEFAULT
    return path.resolve()


def initialize_runtime_store() -> SQLiteSecurityStore:
    """Explicit local-only bootstrap; call with executors stopped."""
    store = SQLiteSecurityStore(configured_path())
    store.initialize()
    return store


def require_runtime_store() -> SQLiteSecurityStore:
    """Return existing, supported store; never create schema or downgrade."""
    path = configured_path()
    if not path.is_file():
        raise SecurityStoreError("SQLite authority not initialized")
    store = SQLiteSecurityStore(path)
    # Verify schema rather than merely that the file exists. This must not
    # create another database or silently redirect to legacy JSONL.
    store.get_request("__schema_healthcheck__")
    return store


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ['init']:
        initialized = initialize_runtime_store()
        print('Initialized local SQLite authority:', initialized.path)
    elif len(sys.argv) == 3 and sys.argv[1] == 'migrate-v2-v3':
        store = SQLiteSecurityStore(configured_path())
        store.migrate_v2_to_v3(sys.argv[2], workers_stopped=True)
        print('Migration completed; V2 backup retained at:', sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == 'migrate-v1-v2':
        # Only after explicitly stopping all local execution workers.
        store = SQLiteSecurityStore(configured_path())
        store.migrate_v1_to_v2(sys.argv[2], workers_stopped=True)
        print('Migration completed; V1 backup retained at:', sys.argv[2])
    else:
        raise SystemExit('Use: python -m execution_runtime init | migrate-v1-v2 BACKUP_PATH | migrate-v2-v3 BACKUP_PATH')
