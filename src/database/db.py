"""
SQLite Database Management & Repository Foundation.

Manages connections, schema initialization, transactional persistence,
and historical queries for Network Attack Detection and Temporal Forecasting.

Implements two cleanly separated audit subsystems:
1. Detection History: Master session audit + capped detailed threat records (max 1,000).
2. Forecasting History: Master session audit + granular 60-second window records.

Operational & Privacy Safeguards:
- Foreign keys strictly enforced on all connections (PRAGMA foreign_keys = ON).
- Atomic master/detail transactions with automatic rollback on failure.
- Zero raw IP addresses or raw packet payloads stored.
- Fully parameterized queries (preventing SQL injection).
- Frozen forecasting decision threshold theta = 0.12 preserved.
"""

import sqlite3
import json
import math
import uuid
import hashlib
import logging
from typing import Optional, Dict, Any, List, Tuple, Set
from pathlib import Path
from src.config import Config

logger = logging.getLogger(__name__)

# Maximum detailed threat records stored per detection session (prevents database bloat)
MAX_DETECTION_DETAIL_RECORDS = 1000

# Frozen forecasting decision threshold
FROZEN_FORECASTING_THRESHOLD = 0.12

# SQLite Concurrency & Resilience Settings (Phase 8.2.2 / DEF-02)
DEFAULT_BUSY_TIMEOUT_MS = 5000
DEFAULT_BUSY_TIMEOUT_SEC = 5.0

# Tracks persistent database paths that have already been initialized with WAL mode
# Prevents redundant PRAGMA executions and lock contention on active connections
_INITIALIZED_WAL_PATHS: Set[str] = set()


def _is_in_memory_db(path: Optional[str]) -> bool:
    """
    Determines whether the given database path targets an ephemeral in-memory database.
    In-memory databases do not support or require Write-Ahead Logging (WAL).
    """
    if not path:
        return True
    path_str = str(path).strip()
    if path_str == ":memory:":
        return True
    if path_str.startswith("file:") and ("mode=memory" in path_str or ":memory:" in path_str):
        return True
    return False


def _ensure_wal_mode(conn: sqlite3.Connection, db_path: str) -> None:
    """
    Enables Write-Ahead Logging (WAL) for persistent disk-based SQLite databases.
    Ensures initialization is safely performed once per database path to avoid
    exclusive lock contention or interference with active transactions.
    """
    if _is_in_memory_db(db_path):
        return

    try:
        canonical_path = str(Path(db_path).resolve())
    except Exception:
        canonical_path = str(db_path)

    if canonical_path in _INITIALIZED_WAL_PATHS:
        return

    try:
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode;")
        row = cur.fetchone()
        current_mode = str(row[0]).strip().lower() if row and row[0] else ""

        if current_mode == "wal":
            # Already confirmed WAL mode: cache path and avoid redundant PRAGMAs
            _INITIALIZED_WAL_PATHS.add(canonical_path)
            return

        cur.execute("PRAGMA journal_mode = WAL;")
        new_row = cur.fetchone()
        new_mode = str(new_row[0]).strip().lower() if new_row and new_row[0] else ""

        if new_mode == "wal":
            _INITIALIZED_WAL_PATHS.add(canonical_path)
            logger.info("SQLite database at '%s' configured to WAL mode (was: %s).", canonical_path, current_mode)
        else:
            logger.warning(
                "SQLite database at '%s' refused WAL mode (retained: %s). Continuing with current journal mode.",
                canonical_path, new_mode or "unknown"
            )
    except Exception as e:
        # Non-fatal: Log warning but do not crash (e.g. read-only filesystem or transient lock).
        # Path is intentionally NOT cached so recovery can occur when access is restored.
        logger.warning("Could not configure WAL mode for '%s': %s", db_path, e)


def get_db_connection(
    db_path: Optional[str] = None,
    timeout: float = DEFAULT_BUSY_TIMEOUT_SEC
) -> sqlite3.Connection:
    """
    Establish and return an SQLite database connection with resilient concurrency settings.
    Configures:
    - Row factory (sqlite3.Row)
    - Busy timeout of 5000ms (5.0s) to handle concurrent write lock contention
    - Explicit foreign key constraint enforcement (PRAGMA foreign_keys = ON)
    - Write-Ahead Logging (WAL) mode for persistent database files (cached per path)
    """
    path = db_path
    if not path:
        try:
            from flask import current_app, has_app_context
            if has_app_context() and current_app and current_app.config.get("DATABASE"):
                path = current_app.config["DATABASE"]
        except Exception:
            pass
    if not path:
        path = Config.DATABASE

    # 1. Connect with 5000ms driver timeout
    conn = sqlite3.connect(path, timeout=timeout)
    conn.row_factory = sqlite3.Row

    # 2. Configure busy timeout pragma in milliseconds (5000ms default)
    busy_ms = int(timeout * 1000)
    conn.execute(f"PRAGMA busy_timeout = {busy_ms};")

    # 3. Explicitly enforce foreign key constraints per connection
    conn.execute("PRAGMA foreign_keys = ON;")

    # 4. Safely ensure WAL mode for persistent databases (executed once per canonical path)
    if not _is_in_memory_db(path):
        _ensure_wal_mode(conn, str(path))

    return conn


def _migrate_system_alerts(conn: sqlite3.Connection) -> bool:
    """
    Migrates legacy system_alerts table to modern Phase 7.5 schema if needed.
    Preserves all existing legacy data, legacy columns, and test expectations.
    Uses a 12-step transactional table migration with rollback on error.
    """
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='system_alerts';")
    if not cur.fetchone():
        return False
    cur.execute("PRAGMA table_info(system_alerts);")
    cols = [r[1] for r in cur.fetchall()]
    if "alert_id" in cols:
        return False  # Already on modern schema

    conn.execute("PRAGMA foreign_keys = OFF;")
    cur.execute("BEGIN TRANSACTION;")
    try:
        cur.execute("""
        CREATE TABLE system_alerts_v2 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT UNIQUE NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            source_subsystem TEXT NOT NULL CHECK(source_subsystem IN ('DETECTION', 'FORECASTING', 'SYSTEM')),
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('INFO', 'WARNING', 'CRITICAL')),
            alert_level TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            attack_type TEXT DEFAULT 'NONE',
            session_id TEXT,
            model_decision_score REAL,
            threshold REAL,
            is_read INTEGER DEFAULT 0 CHECK(is_read IN (0, 1)),
            resolved INTEGER DEFAULT 0 CHECK(resolved IN (0, 1)),
            dedup_fingerprint TEXT UNIQUE NOT NULL
        );
        """)
        cur.execute("""
        INSERT INTO system_alerts_v2 (
            id, alert_id, timestamp, source_subsystem, alert_type, severity, alert_level,
            title, description, attack_type, session_id, model_decision_score, threshold,
            is_read, resolved, dedup_fingerprint
        )
        SELECT
            id,
            'legacy_' || id,
            timestamp,
            'SYSTEM',
            'LEGACY_ALERT',
            CASE
                WHEN UPPER(COALESCE(alert_level, '')) IN ('INFO', 'WARNING', 'CRITICAL') THEN UPPER(alert_level)
                ELSE 'INFO'
            END,
            COALESCE(alert_level, 'INFO'),
            'Legacy System Alert #' || id,
            description,
            COALESCE(attack_type, 'NONE'),
            NULL,
            NULL,
            NULL,
            COALESCE(resolved, 0),
            COALESCE(resolved, 0),
            'legacy_fp_' || id
        FROM system_alerts;
        """)
        cur.execute("DROP TABLE system_alerts;")
        cur.execute("ALTER TABLE system_alerts_v2 RENAME TO system_alerts;")
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute("PRAGMA foreign_keys = ON;")


def init_db(db_path: Optional[str] = None) -> None:
    """
    Initialize SQLite schema for detection, forecasting, and alert subsystems.
    Preserves legacy tables, performs transactional migrations if needed,
    and creates relational audit tables and indexes.
    """
    schema = """
    -- ========================================================================
    -- Legacy Tables (Preserved for backwards compatibility)
    -- ========================================================================
    CREATE TABLE IF NOT EXISTS attack_predictions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        source_ip TEXT,
        destination_ip TEXT,
        protocol TEXT,
        flow_duration REAL,
        packet_count INTEGER,
        byte_rate REAL,
        predicted_label TEXT,
        confidence REAL,
        is_attack INTEGER,
        model_used TEXT
    );

    CREATE TABLE IF NOT EXISTS system_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id TEXT UNIQUE NOT NULL,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        source_subsystem TEXT NOT NULL CHECK(source_subsystem IN ('DETECTION', 'FORECASTING', 'SYSTEM')),
        alert_type TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('INFO', 'WARNING', 'CRITICAL')),
        alert_level TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        attack_type TEXT DEFAULT 'NONE',
        session_id TEXT,
        model_decision_score REAL,
        threshold REAL,
        is_read INTEGER DEFAULT 0 CHECK(is_read IN (0, 1)),
        resolved INTEGER DEFAULT 0 CHECK(resolved IN (0, 1)),
        dedup_fingerprint TEXT UNIQUE NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON system_alerts (timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_unread ON system_alerts (is_read, severity);
    CREATE INDEX IF NOT EXISTS idx_alerts_subsystem ON system_alerts (source_subsystem);
    CREATE INDEX IF NOT EXISTS idx_alerts_session_id ON system_alerts (session_id);
    CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON system_alerts (dedup_fingerprint);

    -- ========================================================================
    -- Subsystem A: Detection Audit Tables
    -- ========================================================================
    CREATE TABLE IF NOT EXISTS detection_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT UNIQUE NOT NULL,
        filename TEXT NOT NULL,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        total_flows INTEGER NOT NULL,
        benign_count INTEGER NOT NULL,
        malicious_count INTEGER NOT NULL,
        attack_rate REAL NOT NULL,
        class_distribution TEXT NOT NULL,
        top_attack_type TEXT DEFAULT 'NONE',
        model_identification TEXT NOT NULL,
        analysis_status TEXT NOT NULL CHECK(analysis_status IN ('COMPLETED', 'PARTIAL', 'FAILED')),
        notes TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_detection_history_timestamp ON detection_history (timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_detection_history_session_id ON detection_history (session_id);
    CREATE INDEX IF NOT EXISTS idx_detection_history_status ON detection_history (analysis_status);

    CREATE TABLE IF NOT EXISTS detection_threat_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        flow_index INTEGER NOT NULL,
        predicted_label TEXT NOT NULL,
        confidence REAL NOT NULL,
        top_alternatives TEXT,
        FOREIGN KEY (session_id) REFERENCES detection_history (session_id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_detection_threats_session ON detection_threat_records (session_id);

    -- ========================================================================
    -- Subsystem B: Forecasting Audit Tables
    -- ========================================================================
    CREATE TABLE IF NOT EXISTS forecasting_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT UNIQUE NOT NULL,
        filename TEXT NOT NULL,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        input_flows INTEGER NOT NULL,
        windows_aggregated INTEGER NOT NULL,
        valid_samples INTEGER NOT NULL,
        attack_windows INTEGER NOT NULL,
        attack_window_rate REAL NOT NULL,
        latest_input_start TEXT NOT NULL,
        latest_input_end TEXT NOT NULL,
        latest_target_start TEXT NOT NULL,
        latest_target_end TEXT NOT NULL,
        latest_decision_score REAL NOT NULL,
        applied_threshold REAL NOT NULL DEFAULT 0.12,
        latest_forecast_status TEXT NOT NULL,
        model_identification TEXT NOT NULL,
        analysis_status TEXT NOT NULL CHECK(analysis_status IN ('COMPLETED', 'PARTIAL', 'FAILED')),
        diagnostics_json TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_forecasting_history_timestamp ON forecasting_history (timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_forecasting_history_session_id ON forecasting_history (session_id);
    CREATE INDEX IF NOT EXISTS idx_forecasting_history_status ON forecasting_history (analysis_status);

    CREATE TABLE IF NOT EXISTS forecasting_window_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        window_index INTEGER NOT NULL,
        window_timestamp TEXT NOT NULL,
        target_window_start TEXT NOT NULL,
        target_window_end TEXT NOT NULL,
        model_decision_score REAL NOT NULL,
        applied_threshold REAL NOT NULL DEFAULT 0.12,
        attack_forecast INTEGER NOT NULL,
        predicted_label INTEGER NOT NULL,
        FOREIGN KEY (session_id) REFERENCES forecasting_history (session_id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_forecasting_windows_session ON forecasting_window_records (session_id);
    CREATE INDEX IF NOT EXISTS idx_forecasting_windows_timestamp ON forecasting_window_records (window_timestamp);

    -- ========================================================================
    -- Cascading Alert Cleanup Triggers (Phase 8.2.3 / DEF-03)
    -- ========================================================================
    CREATE TRIGGER IF NOT EXISTS trg_cascade_delete_detection_alerts
    AFTER DELETE ON detection_history
    FOR EACH ROW
    BEGIN
        DELETE FROM system_alerts
        WHERE session_id = OLD.session_id
          AND source_subsystem = 'DETECTION';
    END;

    CREATE TRIGGER IF NOT EXISTS trg_cascade_delete_forecasting_alerts
    AFTER DELETE ON forecasting_history
    FOR EACH ROW
    BEGIN
        DELETE FROM system_alerts
        WHERE session_id = OLD.session_id
          AND source_subsystem = 'FORECASTING';
    END;
    """
    conn = get_db_connection(db_path)
    try:
        # 1. Execute safe migration for legacy system_alerts table if present
        _migrate_system_alerts(conn)
        # 2. Initialize relational schemas and performance indexes
        with conn:
            conn.executescript(schema)
    finally:
        conn.close()


# =============================================================================
# Detection Repository Functions
# =============================================================================

def create_detection_session(
    session_data: Dict[str, Any],
    threat_records: Optional[List[Dict[str, Any]]] = None,
    db_path: Optional[str] = None
) -> str:
    """
    Persist an Attack Detection session and optional flagged threat details in an atomic transaction.

    Args:
        session_data: Master summary metrics. Must include:
            session_id, filename, total_flows, benign_count, malicious_count, attack_rate, class_distribution.
        threat_records: Optional list of flagged non-benign flow dictionaries.
            Capped at MAX_DETECTION_DETAIL_RECORDS (1,000) to protect database sizing.
        db_path: Optional database path override.

    Returns:
        session_id of created record.

    Raises:
        ValueError if required fields are missing.
        Exception on SQL or transaction failure (triggers complete rollback).
    """
    required = ["session_id", "filename", "total_flows", "benign_count", "malicious_count", "attack_rate", "class_distribution"]
    missing = [k for k in required if k not in session_data]
    if missing:
        raise ValueError(f"Detection session data missing required fields: {missing}")

    session_id = str(session_data["session_id"])
    filename = str(session_data["filename"])
    total_flows = int(session_data["total_flows"])
    benign_count = int(session_data["benign_count"])
    malicious_count = int(session_data["malicious_count"])
    attack_rate = float(session_data["attack_rate"])

    # Ensure class distribution is serialized JSON string representing the complete analysis
    dist = session_data["class_distribution"]
    class_dist_json = json.dumps(dist) if isinstance(dist, dict) else str(dist)

    top_attack = str(session_data.get("top_attack_type", "NONE"))
    model_id = str(session_data.get("model_identification", "Random Forest Classifier (100 Trees, 70 Features)"))
    status = str(session_data.get("analysis_status", "COMPLETED"))
    if status not in ("COMPLETED", "PARTIAL", "FAILED"):
        status = "COMPLETED"
    notes = session_data.get("notes")

    # Detail records capped at MAX_DETECTION_DETAIL_RECORDS
    records_to_insert = (threat_records or [])[:MAX_DETECTION_DETAIL_RECORDS]

    conn = get_db_connection(db_path)
    try:
        with conn:
            # 1. Insert master session record
            conn.execute(
                """
                INSERT INTO detection_history (
                    session_id, filename, total_flows, benign_count, malicious_count,
                    attack_rate, class_distribution, top_attack_type, model_identification,
                    analysis_status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id, filename, total_flows, benign_count, malicious_count,
                    attack_rate, class_dist_json, top_attack, model_id,
                    status, notes
                )
            )

            # 2. Insert child threat records if any
            if records_to_insert:
                detail_rows = []
                for rec in records_to_insert:
                    alts = rec.get("top_alternatives")
                    alts_json = json.dumps(alts) if isinstance(alts, (list, dict)) else (str(alts) if alts else None)
                    detail_rows.append((
                        session_id,
                        int(rec["flow_index"]),
                        str(rec["predicted_label"]),
                        float(rec["confidence"]),
                        alts_json
                    ))

                conn.executemany(
                    """
                    INSERT INTO detection_threat_records (
                        session_id, flow_index, predicted_label, confidence, top_alternatives
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    detail_rows
                )
        return session_id
    finally:
        conn.close()


def get_detection_history(
    page: int = 1,
    page_size: int = 20,
    search: Optional[str] = None,
    status: Optional[str] = None,
    db_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Retrieve paginated detection history audit records with optional search and filtering.
    """
    page = max(1, int(page))
    page_size = max(1, min(100, int(page_size)))
    offset = (page - 1) * page_size

    where_clauses = []
    params: List[Any] = []

    if search and search.strip():
        term = f"%{search.strip()}%"
        where_clauses.append("(filename LIKE ? OR session_id LIKE ?)")
        params.extend([term, term])

    if status and status != "ALL":
        if status == "THREATS_ONLY":
            where_clauses.append("malicious_count > 0")
        elif status == "CLEAN_ONLY":
            where_clauses.append("malicious_count = 0")
        elif status in ("COMPLETED", "PARTIAL", "FAILED"):
            where_clauses.append("analysis_status = ?")
            params.append(status)

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

    conn = get_db_connection(db_path)
    try:
        # Count total matching rows
        count_cursor = conn.execute(f"SELECT COUNT(*) FROM detection_history {where_sql}", params)
        total_records = count_cursor.fetchone()[0]

        # Fetch page slice
        query = f"""
            SELECT * FROM detection_history
            {where_sql}
            ORDER BY timestamp DESC, id DESC
            LIMIT ? OFFSET ?
        """
        rows = conn.execute(query, params + [page_size, offset]).fetchall()

        records = []
        for r in rows:
            d = dict(r)
            try:
                d["class_distribution"] = json.loads(d["class_distribution"])
            except (ValueError, TypeError):
                pass
            records.append(d)

        total_pages = math.ceil(total_records / page_size) if total_records > 0 else 1

        return {
            "page": page,
            "page_size": page_size,
            "total_records": total_records,
            "total_pages": total_pages,
            "records": records
        }
    finally:
        conn.close()


def get_detection_session_detail(
    session_id: str,
    db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """
    Retrieve a single detection audit session along with its detailed threat flow records.
    """
    conn = get_db_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM detection_history WHERE session_id = ?",
            (session_id,)
        ).fetchone()

        if not row:
            return None

        session_dict = dict(row)
        try:
            session_dict["class_distribution"] = json.loads(session_dict["class_distribution"])
        except (ValueError, TypeError):
            pass

        threat_rows = conn.execute(
            "SELECT * FROM detection_threat_records WHERE session_id = ? ORDER BY flow_index ASC",
            (session_id,)
        ).fetchall()

        threat_records = []
        for tr in threat_rows:
            t_dict = dict(tr)
            if t_dict.get("top_alternatives"):
                try:
                    t_dict["top_alternatives"] = json.loads(t_dict["top_alternatives"])
                except (ValueError, TypeError):
                    pass
            threat_records.append(t_dict)

        session_dict["threat_records"] = threat_records
        session_dict["threats_capped"] = session_dict["malicious_count"] > MAX_DETECTION_DETAIL_RECORDS
        session_dict["threat_records_limit"] = MAX_DETECTION_DETAIL_RECORDS

        return session_dict
    finally:
        conn.close()


def delete_detection_session(
    session_id: str,
    db_path: Optional[str] = None
) -> bool:
    """
    Delete a detection audit session. Cascades to delete child threat records
    (via FK) and associated DETECTION alerts (via trg_cascade_delete_detection_alerts).
    """
    conn = get_db_connection(db_path)
    try:
        with conn:
            cursor = conn.execute(
                "DELETE FROM detection_history WHERE session_id = ?",
                (session_id,)
            )
            return cursor.rowcount > 0
    finally:
        conn.close()


# =============================================================================
# Forecasting Repository Functions
# =============================================================================

def create_forecasting_session(
    session_data: Dict[str, Any],
    window_records: Optional[List[Dict[str, Any]]] = None,
    db_path: Optional[str] = None
) -> str:
    """
    Persist an Attack Forecasting session and granular 60-second window records in an atomic transaction.

    Args:
        session_data: Master forecasting summary metrics.
        window_records: Optional list of chronological 60-second window records.
        db_path: Optional database path override.

    Returns:
        session_id of created record.

    Raises:
        ValueError if required fields are missing.
        Exception on SQL or transaction failure (triggers complete rollback).
    """
    required = [
        "session_id", "filename", "input_flows", "windows_aggregated", "valid_samples",
        "attack_windows", "latest_input_start", "latest_input_end", "latest_target_start",
        "latest_target_end", "latest_decision_score"
    ]
    missing = [k for k in required if k not in session_data]
    if missing:
        raise ValueError(f"Forecasting session data missing required fields: {missing}")

    session_id = str(session_data["session_id"])
    filename = str(session_data["filename"])
    input_flows = int(session_data["input_flows"])
    windows_aggregated = int(session_data["windows_aggregated"])
    valid_samples = int(session_data["valid_samples"])
    attack_windows = int(session_data["attack_windows"])
    attack_window_rate = float(session_data.get("attack_window_rate", (attack_windows / valid_samples * 100) if valid_samples > 0 else 0.0))

    latest_input_start = str(session_data["latest_input_start"])
    latest_input_end = str(session_data["latest_input_end"])
    latest_target_start = str(session_data["latest_target_start"])
    latest_target_end = str(session_data["latest_target_end"])

    latest_score = float(session_data["latest_decision_score"])
    applied_th = float(session_data.get("applied_threshold", FROZEN_FORECASTING_THRESHOLD))

    latest_status = str(session_data.get(
        "latest_forecast_status",
        "ATTACK FORECAST" if latest_score >= applied_th else "NORMAL TRAFFIC"
    ))
    model_id = str(session_data.get("model_identification", "Random Forest Balanced (100 Trees, 29 Temporal Features)"))
    status = str(session_data.get("analysis_status", "COMPLETED"))
    if status not in ("COMPLETED", "PARTIAL", "FAILED"):
        status = "COMPLETED"

    diag = session_data.get("diagnostics_json")
    diag_json = json.dumps(diag) if isinstance(diag, dict) else (str(diag) if diag else None)

    conn = get_db_connection(db_path)
    try:
        with conn:
            # 1. Insert master session record
            conn.execute(
                """
                INSERT INTO forecasting_history (
                    session_id, filename, input_flows, windows_aggregated, valid_samples,
                    attack_windows, attack_window_rate, latest_input_start, latest_input_end,
                    latest_target_start, latest_target_end, latest_decision_score, applied_threshold,
                    latest_forecast_status, model_identification, analysis_status, diagnostics_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id, filename, input_flows, windows_aggregated, valid_samples,
                    attack_windows, attack_window_rate, latest_input_start, latest_input_end,
                    latest_target_start, latest_target_end, latest_score, applied_th,
                    latest_status, model_id, status, diag_json
                )
            )

            # 2. Insert granular window records if any
            if window_records:
                w_rows = []
                for wr in window_records:
                    score = float(wr.get("model_decision_score", wr.get("attack_probability", 0.0)))
                    is_attack = int(bool(wr.get("attack_forecast", score >= applied_th)))
                    lbl = int(wr.get("predicted_label", is_attack))

                    w_rows.append((
                        session_id,
                        int(wr["window_index"]),
                        str(wr["window_timestamp"]),
                        str(wr["target_window_start"]),
                        str(wr["target_window_end"]),
                        score,
                        applied_th,
                        is_attack,
                        lbl
                    ))

                conn.executemany(
                    """
                    INSERT INTO forecasting_window_records (
                        session_id, window_index, window_timestamp, target_window_start,
                        target_window_end, model_decision_score, applied_threshold,
                        attack_forecast, predicted_label
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    w_rows
                )
        return session_id
    finally:
        conn.close()


def get_forecasting_history(
    page: int = 1,
    page_size: int = 20,
    search: Optional[str] = None,
    status: Optional[str] = None,
    db_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Retrieve paginated forecasting history audit records with optional search and filtering.
    """
    page = max(1, int(page))
    page_size = max(1, min(100, int(page_size)))
    offset = (page - 1) * page_size

    where_clauses = []
    params: List[Any] = []

    if search and search.strip():
        term = f"%{search.strip()}%"
        where_clauses.append("(filename LIKE ? OR session_id LIKE ?)")
        params.extend([term, term])

    if status and status != "ALL":
        if status == "THREATS_ONLY":
            where_clauses.append("attack_windows > 0")
        elif status == "CLEAN_ONLY":
            where_clauses.append("attack_windows = 0")
        elif status in ("COMPLETED", "PARTIAL", "FAILED"):
            where_clauses.append("analysis_status = ?")
            params.append(status)

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

    conn = get_db_connection(db_path)
    try:
        count_cursor = conn.execute(f"SELECT COUNT(*) FROM forecasting_history {where_sql}", params)
        total_records = count_cursor.fetchone()[0]

        query = f"""
            SELECT * FROM forecasting_history
            {where_sql}
            ORDER BY timestamp DESC, id DESC
            LIMIT ? OFFSET ?
        """
        rows = conn.execute(query, params + [page_size, offset]).fetchall()

        records = []
        for r in rows:
            d = dict(r)
            if d.get("diagnostics_json"):
                try:
                    d["diagnostics_json"] = json.loads(d["diagnostics_json"])
                except (ValueError, TypeError):
                    pass
            records.append(d)

        total_pages = math.ceil(total_records / page_size) if total_records > 0 else 1

        return {
            "page": page,
            "page_size": page_size,
            "total_records": total_records,
            "total_pages": total_pages,
            "records": records
        }
    finally:
        conn.close()


def get_forecasting_session_detail(
    session_id: str,
    db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """
    Retrieve a single forecasting audit session along with its granular 60-second window records.
    """
    conn = get_db_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM forecasting_history WHERE session_id = ?",
            (session_id,)
        ).fetchone()

        if not row:
            return None

        session_dict = dict(row)
        if session_dict.get("diagnostics_json"):
            try:
                session_dict["diagnostics_json"] = json.loads(session_dict["diagnostics_json"])
            except (ValueError, TypeError):
                pass

        window_rows = conn.execute(
            "SELECT * FROM forecasting_window_records WHERE session_id = ? ORDER BY window_index ASC",
            (session_id,)
        ).fetchall()

        w_list = []
        for wr in window_rows:
            wd = dict(wr)
            if "attack_probability" not in wd:
                wd["attack_probability"] = wd.get("model_decision_score", 0.0)
            w_list.append(wd)
        session_dict["window_records"] = w_list
        return session_dict
    finally:
        conn.close()


def delete_forecasting_session(
    session_id: str,
    db_path: Optional[str] = None
) -> bool:
    """
    Delete a forecasting audit session. Cascades to delete child window records
    (via FK) and associated FORECASTING alerts (via trg_cascade_delete_forecasting_alerts).
    """
    conn = get_db_connection(db_path)
    try:
        with conn:
            cursor = conn.execute(
                "DELETE FROM forecasting_history WHERE session_id = ?",
                (session_id,)
            )
            return cursor.rowcount > 0
    finally:
        conn.close()


# =============================================================================
# Global Summary Metrics
# =============================================================================

def get_history_summary_metrics(db_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Calculate global summary metrics aggregated across detection and forecasting audit tables.
    """
    conn = get_db_connection(db_path)
    try:
        # Detection aggregates
        det_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_sessions,
                COALESCE(SUM(total_flows), 0) AS total_flows,
                COALESCE(SUM(malicious_count), 0) AS total_attacks
            FROM detection_history
            WHERE analysis_status = 'COMPLETED'
            """
        ).fetchone()

        # Forecasting aggregates
        fc_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_sessions,
                COALESCE(SUM(input_flows), 0) AS total_flows,
                COALESCE(SUM(windows_aggregated), 0) AS total_windows,
                COALESCE(SUM(valid_samples), 0) AS total_samples,
                COALESCE(SUM(attack_windows), 0) AS total_attack_windows
            FROM forecasting_history
            WHERE analysis_status = 'COMPLETED'
            """
        ).fetchone()

        det_sessions = det_row["total_sessions"] if det_row else 0
        det_flows = det_row["total_flows"] if det_row else 0
        det_attacks = det_row["total_attacks"] if det_row else 0

        fc_sessions = fc_row["total_sessions"] if fc_row else 0
        fc_flows = fc_row["total_flows"] if fc_row else 0
        fc_windows = fc_row["total_windows"] if fc_row else 0
        fc_samples = fc_row["total_samples"] if fc_row else 0
        fc_attacks = fc_row["total_attack_windows"] if fc_row else 0

        return {
            "detection": {
                "total_sessions": det_sessions,
                "total_flows": det_flows,
                "total_attacks": det_attacks
            },
            "forecasting": {
                "total_sessions": fc_sessions,
                "total_flows": fc_flows,
                "total_windows": fc_windows,
                "valid_samples": fc_samples,
                "attack_windows": fc_attacks
            },
            "overall": {
                "total_audit_sessions": det_sessions + fc_sessions,
                "total_flows_inspected": det_flows + fc_flows,
                "total_threats_identified": det_attacks + fc_attacks
            }
        }
    finally:
        conn.close()


def get_dashboard_telemetry_metrics(db_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Calculates aggregated metrics for the Overview Dashboard (/api/metrics).
    Aggregates:
    - Retrospective flow detection totals and class distribution from detection_history
    - 1-Minute lookahead forecasting attack windows from forecasting_history
    - Active unread security alert statistics from system_alerts
    - Derives overall system threat level (CRITICAL / ELEVATED / NOMINAL)

    Returns flat dictionary matching the dashboard.js expected schema.
    """
    conn = get_db_connection(db_path)
    try:
        # Check if tables exist (safe recovery for uninitialized in-memory test databases)
        table_check = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='detection_history'"
        ).fetchone()
        if not table_check:
            return {
                "total_flows_inspected": 0,
                "attacks_detected": 0,
                "normal_flows": 0,
                "attack_distribution": {},
                "forecasted_attack_windows": 0,
                "risk_level": "NOMINAL",
                "telemetry_metadata": {
                    "detection_sessions": 0,
                    "forecasting_sessions": 0,
                    "forecasting_input_flows": 0,
                    "forecasting_windows_aggregated": 0,
                    "total_alerts_count": 0,
                    "unread_alerts_total": 0,
                    "unread_alerts_critical": 0,
                    "unread_alerts_warning": 0
                },
                "latest_detection_session": None,
                "latest_forecasting_session": None,
                "temporal_trend": [],
                "recent_activity": []
            }

        # 1. Detection aggregates (retrospective flow triage)
        det_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_sessions,
                COALESCE(SUM(total_flows), 0) AS total_flows,
                COALESCE(SUM(benign_count), 0) AS total_benign,
                COALESCE(SUM(malicious_count), 0) AS total_attacks
            FROM detection_history
            WHERE analysis_status = 'COMPLETED'
            """
        ).fetchone()

        # 2. Forecasting aggregates (1-minute temporal lookahead)
        fc_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_sessions,
                COALESCE(SUM(input_flows), 0) AS total_input_flows,
                COALESCE(SUM(windows_aggregated), 0) AS total_windows,
                COALESCE(SUM(attack_windows), 0) AS total_attack_windows
            FROM forecasting_history
            WHERE analysis_status = 'COMPLETED'
            """
        ).fetchone()

        # 3. Aggregated attack category distribution across all completed detection runs
        cur = conn.execute(
            """
            SELECT class_distribution
            FROM detection_history
            WHERE analysis_status = 'COMPLETED'
              AND class_distribution IS NOT NULL
              AND class_distribution != ''
            """
        )
        attack_distribution: Dict[str, int] = {}
        for row in cur.fetchall():
            raw_dist = row["class_distribution"] if isinstance(row, sqlite3.Row) else row[0]
            if raw_dist:
                try:
                    dist = json.loads(raw_dist)
                    if isinstance(dist, dict):
                        for k, v in dist.items():
                            if k != "BENIGN":
                                attack_distribution[k] = attack_distribution.get(k, 0) + int(v)
                except Exception:
                    pass

        # Sort attack distribution descending by frequency
        attack_distribution = dict(sorted(attack_distribution.items(), key=lambda item: item[1], reverse=True))

        # 4. Alert counts (total and unread status)
        alert_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_alerts,
                COALESCE(SUM(CASE WHEN is_read = 0 THEN 1 ELSE 0 END), 0) AS unread_total,
                COALESCE(SUM(CASE WHEN is_read = 0 AND UPPER(severity) = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS unread_critical,
                COALESCE(SUM(CASE WHEN is_read = 0 AND UPPER(severity) = 'WARNING' THEN 1 ELSE 0 END), 0) AS unread_warning
            FROM system_alerts
            """
        ).fetchone()

        # 5. Latest completed detection and forecasting session snapshots
        latest_det_row = conn.execute(
            """
            SELECT
                session_id,
                filename,
                timestamp,
                total_flows,
                benign_count,
                malicious_count,
                attack_rate,
                top_attack_type
            FROM detection_history
            WHERE analysis_status = 'COMPLETED'
            ORDER BY timestamp DESC, id DESC
            LIMIT 1
            """
        ).fetchone()
        latest_detection_session = (
            {
                "session_id": str(latest_det_row["session_id"]),
                "filename": str(latest_det_row["filename"]),
                "timestamp": str(latest_det_row["timestamp"]),
                "total_flows": int(latest_det_row["total_flows"] or 0),
                "benign_count": int(latest_det_row["benign_count"] or 0),
                "malicious_count": int(latest_det_row["malicious_count"] or 0),
                "attack_rate": round(float(latest_det_row["attack_rate"] or 0.0), 2),
                "top_attack_type": str(latest_det_row["top_attack_type"] or "NONE"),
            }
            if latest_det_row
            else None
        )

        latest_fc_row = conn.execute(
            """
            SELECT
                session_id,
                filename,
                timestamp,
                input_flows,
                windows_aggregated,
                valid_samples,
                attack_windows,
                attack_window_rate,
                latest_decision_score,
                applied_threshold,
                latest_forecast_status
            FROM forecasting_history
            WHERE analysis_status = 'COMPLETED'
            ORDER BY timestamp DESC, id DESC
            LIMIT 1
            """
        ).fetchone()
        latest_forecasting_session = (
            {
                "session_id": str(latest_fc_row["session_id"]),
                "filename": str(latest_fc_row["filename"]),
                "timestamp": str(latest_fc_row["timestamp"]),
                "input_flows": int(latest_fc_row["input_flows"] or 0),
                "windows_aggregated": int(latest_fc_row["windows_aggregated"] or 0),
                "valid_samples": int(latest_fc_row["valid_samples"] or 0),
                "attack_windows": int(latest_fc_row["attack_windows"] or 0),
                "attack_window_rate": round(float(latest_fc_row["attack_window_rate"] or 0.0), 2),
                "latest_decision_score": round(float(latest_fc_row["latest_decision_score"] or 0.0), 4),
                "applied_threshold": float(latest_fc_row["applied_threshold"] or FROZEN_FORECASTING_THRESHOLD),
                "latest_forecast_status": str(latest_fc_row["latest_forecast_status"] or "NORMAL TRAFFIC"),
            }
            if latest_fc_row
            else None
        )

        # 6. Temporal trend points from latest 20 completed forecasting runs (ordered chronologically)
        trend_rows = conn.execute(
            """
            SELECT
                session_id,
                timestamp,
                latest_decision_score,
                applied_threshold,
                latest_forecast_status,
                windows_aggregated,
                attack_windows
            FROM forecasting_history
            WHERE analysis_status = 'COMPLETED'
            ORDER BY id DESC
            LIMIT 20
            """
        ).fetchall()
        temporal_trend = []
        for r in reversed(trend_rows):
            temporal_trend.append({
                "session_id": r["session_id"],
                "timestamp": str(r["timestamp"]),
                "decision_score": round(float(r["latest_decision_score"] or 0.0), 4),
                "threshold": float(r["applied_threshold"] or FROZEN_FORECASTING_THRESHOLD),
                "status": str(r["latest_forecast_status"] or "NORMAL TRAFFIC"),
                "windows_aggregated": int(r["windows_aggregated"] or 0),
                "attack_windows": int(r["attack_windows"] or 0)
            })

        # 7. Recent security activity (latest 5 persisted alerts)
        activity_cur = conn.execute(
            """
            SELECT
                alert_id AS event_id,
                timestamp,
                source_subsystem,
                alert_type,
                severity,
                title,
                attack_type,
                model_decision_score,
                is_read
            FROM system_alerts
            ORDER BY id DESC
            LIMIT 5
            """
        )
        recent_activity = []
        for r in activity_cur.fetchall():
            recent_activity.append({
                "event_id": r["event_id"],
                "timestamp": str(r["timestamp"]),
                "subsystem": str(r["source_subsystem"]),
                "alert_type": str(r["alert_type"]),
                "severity": str(r["severity"]),
                "title": str(r["title"]),
                "attack_type": str(r["attack_type"] or "NONE"),
                "decision_score": round(float(r["model_decision_score"]), 4) if r["model_decision_score"] is not None else None,
                "is_read": bool(r["is_read"])
            })

        det_sessions = int(det_row["total_sessions"]) if det_row else 0
        total_flows = int(det_row["total_flows"]) if det_row else 0
        normal_flows = int(det_row["total_benign"]) if det_row else 0
        attacks_detected = int(det_row["total_attacks"]) if det_row else 0

        fc_sessions = int(fc_row["total_sessions"]) if fc_row else 0
        fc_input_flows = int(fc_row["total_input_flows"]) if fc_row else 0
        fc_windows = int(fc_row["total_windows"]) if fc_row else 0
        forecasted_attack_windows = int(fc_row["total_attack_windows"]) if fc_row else 0

        total_alerts_count = int(alert_row["total_alerts"]) if alert_row and alert_row["total_alerts"] is not None else 0
        unread_total = int(alert_row["unread_total"]) if alert_row and alert_row["unread_total"] is not None else 0
        unread_critical = int(alert_row["unread_critical"]) if alert_row and alert_row["unread_critical"] is not None else 0
        unread_warning = int(alert_row["unread_warning"]) if alert_row and alert_row["unread_warning"] is not None else 0

        # Threat Level Determination using existing severity thresholds
        if unread_critical > 0:
            risk_level = "CRITICAL"
        elif attacks_detected > 0 or forecasted_attack_windows > 0 or unread_warning > 0:
            risk_level = "ELEVATED"
        else:
            risk_level = "NOMINAL"

        return {
            "total_flows_inspected": total_flows,
            "attacks_detected": attacks_detected,
            "normal_flows": normal_flows,
            "attack_distribution": attack_distribution,
            "forecasted_attack_windows": forecasted_attack_windows,
            "risk_level": risk_level,
            "telemetry_metadata": {
                "detection_sessions": det_sessions,
                "forecasting_sessions": fc_sessions,
                "forecasting_input_flows": fc_input_flows,
                "forecasting_windows_aggregated": fc_windows,
                "total_alerts_count": total_alerts_count,
                "unread_alerts_total": unread_total,
                "unread_alerts_critical": unread_critical,
                "unread_alerts_warning": unread_warning
            },
            "latest_detection_session": latest_detection_session,
            "latest_forecasting_session": latest_forecasting_session,
            "temporal_trend": temporal_trend,
            "recent_activity": recent_activity
        }
    except sqlite3.OperationalError as e:
        logger.warning("Dashboard telemetry query operational error: %s", e)
        return {
            "total_flows_inspected": 0,
            "attacks_detected": 0,
            "normal_flows": 0,
            "attack_distribution": {},
            "forecasted_attack_windows": 0,
            "risk_level": "NOMINAL",
            "telemetry_metadata": {
                "detection_sessions": 0,
                "forecasting_sessions": 0,
                "forecasting_input_flows": 0,
                "forecasting_windows_aggregated": 0,
                "total_alerts_count": 0,
                "unread_alerts_total": 0,
                "unread_alerts_critical": 0,
                "unread_alerts_warning": 0
            },
            "latest_detection_session": None,
            "latest_forecasting_session": None,
            "temporal_trend": [],
            "recent_activity": []
        }
    finally:
        conn.close()


# =============================================================================
# Alert Repository Functions (Phase 7.5.2)
# =============================================================================

def create_system_alert(alert_data: Dict[str, Any], db_path: Optional[str] = None) -> Optional[str]:
    """
    Inserts a single system alert with deduplication enforcement.
    Returns alert_id if inserted, or None if skipped as duplicate.
    """
    batch = [alert_data]
    count = create_system_alerts_batch(batch, db_path=db_path)
    return alert_data.get("alert_id") if count > 0 else None


def create_system_alerts_batch(alerts: List[Dict[str, Any]], db_path: Optional[str] = None) -> int:
    """
    Persists a batch of system alerts in a single transaction using INSERT OR IGNORE.
    Prevents duplicate entries via the UNIQUE dedup_fingerprint constraint.
    Returns the count of newly inserted alerts.
    """
    if not alerts:
        return 0

    conn = get_db_connection(db_path)
    inserted = 0
    try:
        with conn:
            for alt in alerts:
                aid = str(alt.get("alert_id") or f"alt_{uuid.uuid4().hex[:12]}")
                subsystem = str(alt.get("source_subsystem", "SYSTEM")).upper().strip()
                if subsystem not in ("DETECTION", "FORECASTING", "SYSTEM"):
                    subsystem = "SYSTEM"
                atype = str(alt.get("alert_type", "GENERAL_ALERT"))
                sev = str(alt.get("severity", "INFO")).upper().strip()
                if sev not in ("CRITICAL", "WARNING", "INFO"):
                    sev = "INFO"
                title = str(alt.get("title", "Security Notification"))
                desc = str(alt.get("description", ""))
                att_type = str(alt.get("attack_type", "NONE"))
                sid = alt.get("session_id")
                score = alt.get("model_decision_score")
                threshold = alt.get("threshold")
                is_read = int(bool(alt.get("is_read", 0)))
                resolved = int(bool(alt.get("resolved", 0)))
                fp = str(alt.get("dedup_fingerprint") or f"fp_{aid}")

                cur = conn.execute("""
                INSERT OR IGNORE INTO system_alerts (
                    alert_id, source_subsystem, alert_type, severity, alert_level,
                    title, description, attack_type, session_id, model_decision_score,
                    threshold, is_read, resolved, dedup_fingerprint
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    aid, subsystem, atype, sev, sev,
                    title, desc, att_type, sid, score,
                    threshold, is_read, resolved, fp
                ))
                if cur.rowcount > 0:
                    inserted += 1
        return inserted
    finally:
        conn.close()


def get_alerts(
    page: int = 1,
    page_size: int = 20,
    status: str = "ALL",
    severity: str = "ALL",
    subsystem: str = "ALL",
    db_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Retrieves paginated alerts with filtering by read/unresolved status, severity, and subsystem.
    Uses parameterized SQL and bounded pagination limits.
    """
    safe_page = max(1, int(page))
    safe_limit = max(1, min(100, int(page_size)))
    offset = (safe_page - 1) * safe_limit

    conn = get_db_connection(db_path)
    try:
        where_clauses = []
        params: List[Any] = []

        # Filter: status
        stat_upper = status.upper().strip() if status else "ALL"
        if stat_upper == "UNREAD_ONLY":
            where_clauses.append("is_read = 0")
        elif stat_upper == "READ_ONLY":
            where_clauses.append("is_read = 1")
        elif stat_upper == "UNRESOLVED_ONLY":
            where_clauses.append("resolved = 0")

        # Filter: severity
        sev_upper = severity.upper().strip() if severity else "ALL"
        if sev_upper in ("CRITICAL", "WARNING", "INFO"):
            where_clauses.append("severity = ?")
            params.append(sev_upper)

        # Filter: subsystem
        sub_upper = subsystem.upper().strip() if subsystem else "ALL"
        if sub_upper in ("DETECTION", "FORECASTING", "SYSTEM"):
            where_clauses.append("source_subsystem = ?")
            params.append(sub_upper)

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        # Total count query
        count_sql = f"SELECT COUNT(*) FROM system_alerts {where_sql}"
        total_records = conn.execute(count_sql, params).fetchone()[0]

        total_pages = math.ceil(total_records / safe_limit) if total_records > 0 else 1

        # Query records
        query_sql = f"""
        SELECT id, alert_id, timestamp, source_subsystem, alert_type, severity,
               alert_level, title, description, attack_type, session_id,
               model_decision_score, threshold, is_read, resolved
        FROM system_alerts
        {where_sql}
        ORDER BY timestamp DESC, id DESC
        LIMIT ? OFFSET ?
        """
        records_params = list(params) + [safe_limit, offset]
        rows = conn.execute(query_sql, records_params).fetchall()

        records = [dict(r) for r in rows]

        # Total unread count
        unread_row = conn.execute("SELECT COUNT(*) FROM system_alerts WHERE is_read = 0;").fetchone()
        unread_count = unread_row[0] if unread_row else 0

        return {
            "page": safe_page,
            "page_size": safe_limit,
            "total_records": total_records,
            "total_pages": total_pages,
            "unread_count": unread_count,
            "records": records
        }
    finally:
        conn.close()


def get_unread_alert_counts(db_path: Optional[str] = None) -> Dict[str, int]:
    """
    Returns unread alert counts across severities for polling navigation badges.
    """
    conn = get_db_connection(db_path)
    try:
        row = conn.execute("""
        SELECT
            COUNT(*) AS unread_count,
            SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_unread,
            SUM(CASE WHEN severity = 'WARNING' THEN 1 ELSE 0 END) AS warning_unread,
            SUM(CASE WHEN severity = 'INFO' THEN 1 ELSE 0 END) AS info_unread
        FROM system_alerts
        WHERE is_read = 0;
        """).fetchone()

        return {
            "unread_count": int(row["unread_count"] or 0),
            "critical_unread": int(row["critical_unread"] or 0),
            "warning_unread": int(row["warning_unread"] or 0),
            "info_unread": int(row["info_unread"] or 0)
        }
    finally:
        conn.close()


def mark_alert_read(alert_id: str, db_path: Optional[str] = None) -> bool:
    """
    Idempotently marks an alert as read (is_read = 1).
    Returns True if the alert exists, False if not found.
    """
    conn = get_db_connection(db_path)
    try:
        with conn:
            row = conn.execute("SELECT id, is_read FROM system_alerts WHERE alert_id = ?;", (alert_id,)).fetchone()
            if not row:
                return False
            if row["is_read"] == 0:
                conn.execute("UPDATE system_alerts SET is_read = 1 WHERE alert_id = ?;", (alert_id,))
            return True
    finally:
        conn.close()


def mark_all_alerts_read(subsystem: Optional[str] = None, db_path: Optional[str] = None) -> int:
    """
    Marks all unread alerts (optionally filtered by subsystem) as read.
    Returns the count of rows updated.
    """
    conn = get_db_connection(db_path)
    try:
        with conn:
            if subsystem and subsystem.upper().strip() in ("DETECTION", "FORECASTING", "SYSTEM"):
                cur = conn.execute(
                    "UPDATE system_alerts SET is_read = 1 WHERE is_read = 0 AND source_subsystem = ?;",
                    (subsystem.upper().strip(),)
                )
            else:
                cur = conn.execute("UPDATE system_alerts SET is_read = 1 WHERE is_read = 0;")
            return cur.rowcount
    finally:
        conn.close()


def delete_alert(alert_id: str, db_path: Optional[str] = None) -> bool:
    """
    Permanently deletes an alert from system_alerts.
    Returns True if deleted, False if not found.
    """
    conn = get_db_connection(db_path)
    try:
        with conn:
            cur = conn.execute("DELETE FROM system_alerts WHERE alert_id = ?;", (alert_id,))
            return cur.rowcount > 0
    finally:
        conn.close()


def get_alert_by_id(alert_id: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Retrieves a single alert record by alert_id.
    """
    conn = get_db_connection(db_path)
    try:
        row = conn.execute("""
        SELECT id, alert_id, timestamp, source_subsystem, alert_type, severity,
               alert_level, title, description, attack_type, session_id,
               model_decision_score, threshold, is_read, resolved
        FROM system_alerts
        WHERE alert_id = ?;
        """, (alert_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()
