"""Backward-compatibility shim forwarding `backend.db` to hardened `nexus_db.sqlite_store`."""

import backend  # noqa: F401
from nexus_db.sqlite_store import (
    DEFAULT_DB_PATH,
    NexusSQLiteStore,
    SentinelDB,
    compute_finding_fingerprint,
    db,
    enrich_finding_age,
    hash_password,
    parse_date_safely,
    verify_password,
)

__all__ = [
    "DEFAULT_DB_PATH",
    "NexusSQLiteStore",
    "SentinelDB",
    "compute_finding_fingerprint",
    "db",
    "enrich_finding_age",
    "hash_password",
    "parse_date_safely",
    "verify_password",
]
