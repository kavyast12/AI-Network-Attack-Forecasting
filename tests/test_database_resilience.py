"""
Unit and Concurrency Tests for SQLite Database Resilience (Phase 8.2.2 / DEF-02).

Verifies:
1. Busy timeout configuration (5000 milliseconds default).
2. Strict foreign-key constraint enforcement.
3. Automatic Write-Ahead Logging (WAL) configuration for persistent databases.
4. Correct non-WAL behavior for in-memory databases (:memory:).
5. Safe WAL initialization caching (avoiding redundant PRAGMA executions).
6. Concurrent read and write resilience across multi-threaded operations.
7. Atomic transaction and rollback preservation on failure.
8. Cascading deletion preservation under WAL mode.
"""

import os
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock
from pathlib import Path

from src.database.db import (
    get_db_connection,
    init_db,
    create_detection_session,
    create_system_alert,
    get_detection_session_detail,
    get_detection_history,
    delete_detection_session,
    DEFAULT_BUSY_TIMEOUT_MS,
    DEFAULT_BUSY_TIMEOUT_SEC,
    _INITIALIZED_WAL_PATHS,
    _is_in_memory_db,
    _ensure_wal_mode,
)


class TestDatabaseResilience(unittest.TestCase):
    """Test suite validating SQLite resilience, concurrency, and WAL mode."""

    def setUp(self):
        """Create an isolated temporary database for each test."""
        self.temp_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.temp_file.name
        self.temp_file.close()

    def tearDown(self):
        """Clean up temporary database files including WAL and SHM sidecars."""
        for ext in ("", "-wal", "-shm"):
            sidecar = self.db_path + ext
            if os.path.exists(sidecar):
                try:
                    os.unlink(sidecar)
                except OSError:
                    pass

    # =========================================================================
    # 1. Busy Timeout Configuration Tests
    # =========================================================================

    def test_default_busy_timeout_configuration(self):
        """Persistent database connection must default to 5000ms busy timeout."""
        conn = get_db_connection(self.db_path)
        try:
            cur = conn.execute("PRAGMA busy_timeout;")
            busy_timeout = cur.fetchone()[0]
            self.assertEqual(busy_timeout, DEFAULT_BUSY_TIMEOUT_MS)
            self.assertEqual(busy_timeout, 5000)
        finally:
            conn.close()

    def test_custom_busy_timeout_parameter(self):
        """Connection must respect custom timeout parameter when provided."""
        custom_sec = 2.5
        conn = get_db_connection(self.db_path, timeout=custom_sec)
        try:
            cur = conn.execute("PRAGMA busy_timeout;")
            busy_timeout = cur.fetchone()[0]
            self.assertEqual(busy_timeout, 2500)
        finally:
            conn.close()

    # =========================================================================
    # 2. Foreign-Key Constraint Enforcement
    # =========================================================================

    def test_foreign_key_enforcement_enabled(self):
        """Foreign key enforcement must be active (PRAGMA foreign_keys = 1)."""
        conn = get_db_connection(self.db_path)
        try:
            cur = conn.execute("PRAGMA foreign_keys;")
            fk_status = cur.fetchone()[0]
            self.assertEqual(fk_status, 1)
        finally:
            conn.close()

    def test_foreign_key_violation_raises_integrity_error(self):
        """Inserting a child record without a valid parent session must raise IntegrityError."""
        init_db(self.db_path)
        conn = get_db_connection(self.db_path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                with conn:
                    conn.execute(
                        """
                        INSERT INTO detection_threat_records (
                            session_id, flow_index, predicted_label, confidence
                        ) VALUES (?, ?, ?, ?)
                        """,
                        ("non_existent_session_id", 0, "DDoS", 0.99)
                    )
        finally:
            conn.close()

    # =========================================================================
    # 3. WAL Mode for Persistent Database
    # =========================================================================

    def test_wal_mode_enabled_for_persistent_database(self):
        """Persistent database must be automatically configured with WAL mode."""
        conn = get_db_connection(self.db_path)
        try:
            cur = conn.execute("PRAGMA journal_mode;")
            mode = cur.fetchone()[0]
            self.assertEqual(str(mode).lower(), "wal")
        finally:
            conn.close()

    def test_wal_mode_persists_across_connections(self):
        """WAL mode must persist in the database header across separate connections."""
        # First connection initializes schema and enables WAL
        init_db(self.db_path)

        # Second independent connection
        conn2 = get_db_connection(self.db_path)
        try:
            cur = conn2.execute("PRAGMA journal_mode;")
            mode = cur.fetchone()[0]
            self.assertEqual(str(mode).lower(), "wal")
        finally:
            conn2.close()

    # =========================================================================
    # 4. In-Memory Database Behavior (:memory:)
    # =========================================================================

    def test_in_memory_database_does_not_enable_wal(self):
        """In-memory databases must maintain memory journal mode and not attempt WAL."""
        conn = get_db_connection(":memory:")
        try:
            cur = conn.execute("PRAGMA journal_mode;")
            mode = cur.fetchone()[0]
            self.assertEqual(str(mode).lower(), "memory")

            # Busy timeout and foreign keys still configured
            timeout = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
            fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
            self.assertEqual(timeout, 5000)
            self.assertEqual(fk, 1)
        finally:
            conn.close()

    def test_in_memory_path_helper(self):
        """_is_in_memory_db must accurately classify memory paths."""
        self.assertTrue(_is_in_memory_db(":memory:"))
        self.assertTrue(_is_in_memory_db(None))
        self.assertTrue(_is_in_memory_db(""))
        self.assertTrue(_is_in_memory_db("file::memory:?cache=shared"))
        self.assertTrue(_is_in_memory_db("file:memdb1?mode=memory&cache=shared"))
        self.assertFalse(_is_in_memory_db(self.db_path))
        self.assertFalse(_is_in_memory_db("network_forecasting.db"))

    # =========================================================================
    # 5. WAL Cache & Idempotence
    # =========================================================================

    def test_wal_initialization_caching(self):
        """_INITIALIZED_WAL_PATHS must track canonical paths to avoid redundant PRAGMA runs."""
        canonical = str(Path(self.db_path).resolve())
        _INITIALIZED_WAL_PATHS.discard(canonical)

        # First connection sets WAL and registers path
        conn1 = get_db_connection(self.db_path)
        conn1.close()
        self.assertIn(canonical, _INITIALIZED_WAL_PATHS)

        # Second connection reuses cache without re-executing PRAGMA journal_mode = WAL
        conn2 = get_db_connection(self.db_path)
        try:
            mode = conn2.execute("PRAGMA journal_mode;").fetchone()[0]
            self.assertEqual(str(mode).lower(), "wal")
        finally:
            conn2.close()

    def test_wal_refusal_not_cached(self):
        """When SQLite refuses WAL mode and retains another mode (e.g. 'delete'), path is NOT cached."""
        canonical = str(Path(self.db_path).resolve())
        _INITIALIZED_WAL_PATHS.discard(canonical)

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        # Query returns 'delete', then PRAGMA journal_mode = WAL also returns 'delete' (refusal)
        mock_cur.fetchone.side_effect = [("delete",), ("delete",)]
        mock_conn.cursor.return_value = mock_cur

        _ensure_wal_mode(mock_conn, self.db_path)

        # Path must NOT be cached when WAL mode is refused
        self.assertNotIn(canonical, _INITIALIZED_WAL_PATHS)
        # Verify attempted to set WAL
        self.assertTrue(any("PRAGMA journal_mode = WAL" in str(c) for c in mock_cur.execute.call_args_list))

    def test_wal_exception_not_cached_and_safe_fallback(self):
        """When WAL initialization raises an exception, path is NOT cached and fallback remains safe."""
        canonical = str(Path(self.db_path).resolve())
        _INITIALIZED_WAL_PATHS.discard(canonical)

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.execute.side_effect = sqlite3.OperationalError("Simulated disk locking or permission error")
        mock_conn.cursor.return_value = mock_cur

        # _ensure_wal_mode must catch exception without raising
        _ensure_wal_mode(mock_conn, self.db_path)

        # Path must NOT be cached
        self.assertNotIn(canonical, _INITIALIZED_WAL_PATHS)

        # Real connection to this path must still open, function, and execute queries safely
        real_conn = get_db_connection(self.db_path)
        try:
            cur = real_conn.execute("SELECT 1;")
            self.assertEqual(cur.fetchone()[0], 1)
        finally:
            real_conn.close()

    def test_already_wal_mode_cached_without_re_executing_wal_pragma(self):
        """If database is already confirmed in WAL mode, path is cached without re-executing PRAGMA WAL."""
        canonical = str(Path(self.db_path).resolve())
        _INITIALIZED_WAL_PATHS.discard(canonical)

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        # Query returns 'wal' immediately
        mock_cur.fetchone.return_value = ("wal",)
        mock_conn.cursor.return_value = mock_cur

        _ensure_wal_mode(mock_conn, self.db_path)

        # Path IS cached because WAL mode was confirmed
        self.assertIn(canonical, _INITIALIZED_WAL_PATHS)
        # Verified that PRAGMA journal_mode = WAL; was NOT executed
        self.assertFalse(any("PRAGMA journal_mode = WAL" in str(c) for c in mock_cur.execute.call_args_list))

    # =========================================================================
    # 6. Concurrent Read/Write Operations (Multi-Threaded)
    # =========================================================================

    def test_concurrent_read_write_operations(self):
        """Concurrent reader and writer threads must succeed without 'database is locked' errors."""
        init_db(self.db_path)

        writers_count = 4
        readers_count = 4
        iterations_per_thread = 15

        errors = []

        def writer_task(thread_id: int):
            for i in range(iterations_per_thread):
                sid = f"thread_sess_{thread_id}_{i}"
                session_data = {
                    "session_id": sid,
                    "filename": f"traffic_thread_{thread_id}.csv",
                    "total_flows": 100,
                    "benign_count": 90,
                    "malicious_count": 10,
                    "attack_rate": 10.0,
                    "class_distribution": {"BENIGN": 90, "DDoS": 10},
                    "top_attack_type": "DDoS",
                    "analysis_status": "COMPLETED"
                }
                threat_records = [
                    {"flow_index": 1, "predicted_label": "DDoS", "confidence": 0.95}
                ]
                try:
                    create_detection_session(session_data, threat_records, db_path=self.db_path)
                    time.sleep(0.002)
                except Exception as e:
                    errors.append((f"Writer {thread_id}", str(e)))

        def reader_task(thread_id: int):
            for _ in range(iterations_per_thread):
                try:
                    _ = get_detection_history(page_size=10, db_path=self.db_path)
                    time.sleep(0.002)
                except Exception as e:
                    errors.append((f"Reader {thread_id}", str(e)))

        threads = []
        for w_idx in range(writers_count):
            threads.append(threading.Thread(target=writer_task, args=(w_idx,)))
        for r_idx in range(readers_count):
            threads.append(threading.Thread(target=reader_task, args=(r_idx,)))

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # All operations must complete with zero concurrency lock errors
        self.assertEqual(len(errors), 0, f"Concurrent operations encountered errors: {errors}")

        # Verify all writer sessions were persisted
        conn = get_db_connection(self.db_path)
        try:
            total_persisted = conn.execute("SELECT COUNT(*) FROM detection_history;").fetchone()[0]
            self.assertEqual(total_persisted, writers_count * iterations_per_thread)
        finally:
            conn.close()

    # =========================================================================
    # 7. Atomic Transaction & Rollback Preservation
    # =========================================================================

    def test_atomic_transaction_rollback_on_failure(self):
        """Failed transactions must roll back completely without partial record persistence."""
        init_db(self.db_path)

        session_id = "rollback_test_session"
        session_data = {
            "session_id": session_id,
            "filename": "rollback_test.csv",
            "total_flows": 50,
            "benign_count": 40,
            "malicious_count": 10,
            "attack_rate": 20.0,
            "class_distribution": {"BENIGN": 40, "Bot": 10},
        }

        # Malformed threat records (missing required 'confidence' key) triggers exception in loop
        malformed_threats = [
            {"flow_index": 0, "predicted_label": "Bot"}  # Missing 'confidence' -> KeyError
        ]

        with self.assertRaises(KeyError):
            create_detection_session(session_data, malformed_threats, db_path=self.db_path)

        # Master session must not be present due to complete rollback
        session = get_detection_session_detail(session_id, db_path=self.db_path)
        self.assertIsNone(session)

    # =========================================================================
    # 8. Cascading Deletion Preservation
    # =========================================================================

    def test_cascading_deletion_remains_active(self):
        """Deleting a parent detection session must cascade-delete child threat records."""
        init_db(self.db_path)

        session_id = "cascade_test_session"
        session_data = {
            "session_id": session_id,
            "filename": "cascade_test.csv",
            "total_flows": 100,
            "benign_count": 98,
            "malicious_count": 2,
            "attack_rate": 2.0,
            "class_distribution": {"BENIGN": 98, "PortScan": 2},
        }
        threat_records = [
            {"flow_index": 5, "predicted_label": "PortScan", "confidence": 0.88},
            {"flow_index": 12, "predicted_label": "PortScan", "confidence": 0.91},
        ]

        create_detection_session(session_data, threat_records, db_path=self.db_path)
        create_system_alert({
            "alert_id": "alt_wal_cascade_01",
            "source_subsystem": "DETECTION",
            "alert_type": "DETECTION_BURST_ATTACK",
            "severity": "CRITICAL",
            "title": "WAL Cascade Alert",
            "description": "WAL mode alert cascade test",
            "session_id": session_id,
            "dedup_fingerprint": "fp_wal_cascade_01"
        }, db_path=self.db_path)

        # Verify parent, children, and alert exist
        session_before = get_detection_session_detail(session_id, db_path=self.db_path)
        self.assertIsNotNone(session_before)
        self.assertEqual(len(session_before.get("threat_records", [])), 2)
        conn = get_db_connection(self.db_path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ?", (session_id,)).fetchone()[0], 1)
        conn.close()

        # Delete parent session
        deleted = delete_detection_session(session_id, db_path=self.db_path)
        self.assertTrue(deleted)

        # Verify child threat records and alerts are cascade-deleted along with parent session
        session_after = get_detection_session_detail(session_id, db_path=self.db_path)
        self.assertIsNone(session_after)
        conn = get_db_connection(self.db_path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ?", (session_id,)).fetchone()[0], 0)
        conn.close()


if __name__ == "__main__":
    unittest.main()
