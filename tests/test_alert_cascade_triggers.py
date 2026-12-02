"""
Unit and Integration Tests for SQLite AFTER DELETE Alert Triggers (Phase 8.2.3 / DEF-03).

Verifies:
A. Detection cascade: deleting detection_history cascades to system_alerts.
B. Forecasting cascade: deleting forecasting_history cascades to system_alerts.
C. Subsystem isolation: identical session_id across subsystems cascades only matching subsystem alerts.
D. SYSTEM alert preservation: SYSTEM alerts and NULL session_id alerts are never deleted.
E. Raw SQL trigger behavior: raw SQL DELETE cascades alerts via SQLite engine triggers independently of Python code.
F. Transaction rollback: rolled back deletions preserve history, child records, and alerts atomically.
G. Existing data & schema preservation: init_db installs triggers idempotently without altering existing records or legacy columns.
"""

import os
import sqlite3
import tempfile
import unittest

from src.database.db import (
    get_db_connection,
    init_db,
    create_detection_session,
    create_forecasting_session,
    create_system_alert,
    delete_detection_session,
    delete_forecasting_session,
    get_alert_by_id,
)


class TestAlertCascadeTriggers(unittest.TestCase):
    """Test suite validating SQLite AFTER DELETE triggers for cascading alert cleanup."""

    def setUp(self):
        """Create an isolated temporary database for each test."""
        self.temp_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.temp_file.name
        self.temp_file.close()
        init_db(self.db_path)

    def tearDown(self):
        """Clean up temporary database files including WAL/SHM sidecars."""
        for ext in ("", "-wal", "-shm"):
            sidecar = self.db_path + ext
            if os.path.exists(sidecar):
                try:
                    os.unlink(sidecar)
                except OSError:
                    pass

    # =========================================================================
    # Test A: Detection Cascade
    # =========================================================================
    def test_a_detection_cascade(self):
        """Deleting a detection session cascades to child threat records and DETECTION alerts."""
        sid = "det_cascade_test_001"
        session_data = {
            "session_id": sid,
            "filename": "Traffic_Scan.csv",
            "total_flows": 100,
            "benign_count": 90,
            "malicious_count": 10,
            "attack_rate": 10.0,
            "class_distribution": {"BENIGN": 90, "PortScan": 10},
            "top_attack_type": "PortScan"
        }
        threat_records = [
            {"flow_index": 1, "predicted_label": "PortScan", "confidence": 0.95},
            {"flow_index": 2, "predicted_label": "PortScan", "confidence": 0.92}
        ]
        create_detection_session(session_data, threat_records=threat_records, db_path=self.db_path)

        # Create associated DETECTION alerts
        create_system_alert({
            "alert_id": "alt_det_cascade_01",
            "source_subsystem": "DETECTION",
            "alert_type": "DETECTION_BURST_ATTACK",
            "severity": "CRITICAL",
            "title": "PortScan Burst",
            "description": "Burst of 10 PortScan flows detected",
            "session_id": sid,
            "dedup_fingerprint": "fp_det_cascade_01"
        }, db_path=self.db_path)

        create_system_alert({
            "alert_id": "alt_det_cascade_02",
            "source_subsystem": "DETECTION",
            "alert_type": "DETECTION_FLOW_THREAT",
            "severity": "WARNING",
            "title": "PortScan Flow",
            "description": "Single PortScan flow detected",
            "session_id": sid,
            "dedup_fingerprint": "fp_det_cascade_02"
        }, db_path=self.db_path)

        # Verify initial state: parent, child, and alerts exist
        conn = get_db_connection(self.db_path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM detection_history WHERE session_id = ?", (sid,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM detection_threat_records WHERE session_id = ?", (sid,)).fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ? AND source_subsystem = 'DETECTION'", (sid,)).fetchone()[0], 2)
        finally:
            conn.close()

        # Delete detection session via repository function
        deleted = delete_detection_session(sid, db_path=self.db_path)
        self.assertTrue(deleted)

        # Verify cascading deletion: history, threat records, and alerts are all removed
        conn = get_db_connection(self.db_path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM detection_history WHERE session_id = ?", (sid,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM detection_threat_records WHERE session_id = ?", (sid,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ?", (sid,)).fetchone()[0], 0)
        finally:
            conn.close()

    # =========================================================================
    # Test B: Forecasting Cascade
    # =========================================================================
    def test_b_forecasting_cascade(self):
        """Deleting a forecasting session cascades to child window records and FORECASTING alerts."""
        sid = "fc_cascade_test_002"
        session_data = {
            "session_id": sid,
            "filename": "DDoS_Traffic.csv",
            "input_flows": 500,
            "windows_aggregated": 10,
            "valid_samples": 8,
            "attack_windows": 3,
            "latest_input_start": "10:00:00",
            "latest_input_end": "10:08:00",
            "latest_target_start": "10:08:00",
            "latest_target_end": "10:09:00",
            "latest_decision_score": 0.45
        }
        window_records = [
            {
                "window_index": 0,
                "window_timestamp": "10:00:00",
                "target_window_start": "10:01:00",
                "target_window_end": "10:02:00",
                "model_decision_score": 0.45
            }
        ]
        create_forecasting_session(session_data, window_records=window_records, db_path=self.db_path)

        # Create associated FORECASTING alerts
        create_system_alert({
            "alert_id": "alt_fc_cascade_01",
            "source_subsystem": "FORECASTING",
            "alert_type": "FORECAST_SUSTAINED_EPISODE",
            "severity": "CRITICAL",
            "title": "Imminent Attack Forecast",
            "description": "Multi-window sustained forecast episode",
            "session_id": sid,
            "model_decision_score": 0.45,
            "threshold": 0.12,
            "dedup_fingerprint": "fp_fc_cascade_01"
        }, db_path=self.db_path)

        # Verify initial state
        conn = get_db_connection(self.db_path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forecasting_history WHERE session_id = ?", (sid,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forecasting_window_records WHERE session_id = ?", (sid,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ? AND source_subsystem = 'FORECASTING'", (sid,)).fetchone()[0], 1)
        finally:
            conn.close()

        # Delete forecasting session via repository function
        deleted = delete_forecasting_session(sid, db_path=self.db_path)
        self.assertTrue(deleted)

        # Verify cascading deletion
        conn = get_db_connection(self.db_path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forecasting_history WHERE session_id = ?", (sid,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forecasting_window_records WHERE session_id = ?", (sid,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ?", (sid,)).fetchone()[0], 0)
        finally:
            conn.close()

    # =========================================================================
    # Test C: Subsystem Isolation
    # =========================================================================
    def test_c_subsystem_isolation(self):
        """Identical session_id in both subsystems: deleting detection removes only detection alerts."""
        shared_sid = "shared_sid_isolation_003"

        # 1. Detection session
        create_detection_session({
            "session_id": shared_sid,
            "filename": "Scan.csv",
            "total_flows": 50,
            "benign_count": 48,
            "malicious_count": 2,
            "attack_rate": 4.0,
            "class_distribution": {"BENIGN": 48, "PortScan": 2}
        }, db_path=self.db_path)

        # 2. Forecasting session with exact same session_id
        create_forecasting_session({
            "session_id": shared_sid,
            "filename": "Forecast.csv",
            "input_flows": 200,
            "windows_aggregated": 5,
            "valid_samples": 4,
            "attack_windows": 1,
            "latest_input_start": "09:00:00",
            "latest_input_end": "09:04:00",
            "latest_target_start": "09:04:00",
            "latest_target_end": "09:05:00",
            "latest_decision_score": 0.20
        }, db_path=self.db_path)

        # 3. Create one alert for each subsystem
        create_system_alert({
            "alert_id": "alt_iso_det",
            "source_subsystem": "DETECTION",
            "alert_type": "DETECTION_FLOW_THREAT",
            "severity": "WARNING",
            "title": "Detection Alert",
            "description": "Detection alert for shared id",
            "session_id": shared_sid,
            "dedup_fingerprint": "fp_iso_det"
        }, db_path=self.db_path)

        create_system_alert({
            "alert_id": "alt_iso_fc",
            "source_subsystem": "FORECASTING",
            "alert_type": "FORECAST_SINGLE_WINDOW",
            "severity": "WARNING",
            "title": "Forecasting Alert",
            "description": "Forecasting alert for shared id",
            "session_id": shared_sid,
            "dedup_fingerprint": "fp_iso_fc"
        }, db_path=self.db_path)

        # 4. Delete ONLY detection session
        delete_detection_session(shared_sid, db_path=self.db_path)

        conn = get_db_connection(self.db_path)
        try:
            # Detection session and detection alert gone
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM detection_history WHERE session_id = ?", (shared_sid,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_iso_det'", ()).fetchone()[0], 0)

            # Forecasting session and forecasting alert MUST remain
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forecasting_history WHERE session_id = ?", (shared_sid,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_iso_fc'", ()).fetchone()[0], 1)
        finally:
            conn.close()

        # 5. Delete forecasting session
        delete_forecasting_session(shared_sid, db_path=self.db_path)

        conn = get_db_connection(self.db_path)
        try:
            # Forecasting session and alert are now gone
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forecasting_history WHERE session_id = ?", (shared_sid,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_iso_fc'", ()).fetchone()[0], 0)
        finally:
            conn.close()

    # =========================================================================
    # Test D: SYSTEM Alert Preservation
    # =========================================================================
    def test_d_system_alert_preservation(self):
        """SYSTEM alerts and alerts with NULL session_id are preserved during history deletions."""
        sid_det = "det_preserve_004"
        sid_fc = "fc_preserve_004"

        create_detection_session({
            "session_id": sid_det,
            "filename": "Det.csv",
            "total_flows": 20,
            "benign_count": 18,
            "malicious_count": 2,
            "attack_rate": 10.0,
            "class_distribution": {"BENIGN": 18, "Bot": 2}
        }, db_path=self.db_path)

        create_forecasting_session({
            "session_id": sid_fc,
            "filename": "Fc.csv",
            "input_flows": 100,
            "windows_aggregated": 3,
            "valid_samples": 2,
            "attack_windows": 1,
            "latest_input_start": "08:00:00",
            "latest_input_end": "08:02:00",
            "latest_target_start": "08:02:00",
            "latest_target_end": "08:03:00",
            "latest_decision_score": 0.30
        }, db_path=self.db_path)

        # 1. Detection alert
        create_system_alert({
            "alert_id": "alt_det_pres",
            "source_subsystem": "DETECTION",
            "alert_type": "DETECTION_BURST_ATTACK",
            "severity": "CRITICAL",
            "title": "Det Alert",
            "description": "Det",
            "session_id": sid_det,
            "dedup_fingerprint": "fp_det_pres"
        }, db_path=self.db_path)

        # 2. Forecasting alert
        create_system_alert({
            "alert_id": "alt_fc_pres",
            "source_subsystem": "FORECASTING",
            "alert_type": "FORECAST_SINGLE_WINDOW",
            "severity": "WARNING",
            "title": "Fc Alert",
            "description": "Fc",
            "session_id": sid_fc,
            "dedup_fingerprint": "fp_fc_pres"
        }, db_path=self.db_path)

        # 3. SYSTEM alert with NULL session_id
        create_system_alert({
            "alert_id": "alt_sys_null_sid",
            "source_subsystem": "SYSTEM",
            "alert_type": "SYSTEM_STARTUP",
            "severity": "INFO",
            "title": "System Startup",
            "description": "Server initialization complete",
            "session_id": None,
            "dedup_fingerprint": "fp_sys_null_sid"
        }, db_path=self.db_path)

        # 4. SYSTEM alert referencing a session_id
        create_system_alert({
            "alert_id": "alt_sys_with_sid",
            "source_subsystem": "SYSTEM",
            "alert_type": "AUDIT_EVENT",
            "severity": "INFO",
            "title": "Audit Event",
            "description": "Audit event during detection run",
            "session_id": sid_det,
            "dedup_fingerprint": "fp_sys_with_sid"
        }, db_path=self.db_path)

        # Delete detection and forecasting sessions
        delete_detection_session(sid_det, db_path=self.db_path)
        delete_forecasting_session(sid_fc, db_path=self.db_path)

        conn = get_db_connection(self.db_path)
        try:
            # Subsystem alerts deleted
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_det_pres'", ()).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_fc_pres'", ()).fetchone()[0], 0)

            # Both SYSTEM alerts MUST remain intact
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_sys_null_sid'", ()).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_sys_with_sid'", ()).fetchone()[0], 1)
        finally:
            conn.close()

    # =========================================================================
    # Test E: Raw SQL Trigger Behavior
    # =========================================================================
    def test_e_raw_sql_trigger_behavior(self):
        """Deleting via raw SQL triggers cascading alert cleanup independently of Python code."""
        sid_det = "raw_sql_det_005"
        sid_fc = "raw_sql_fc_005"

        create_detection_session({
            "session_id": sid_det,
            "filename": "RawDet.csv",
            "total_flows": 10,
            "benign_count": 8,
            "malicious_count": 2,
            "attack_rate": 20.0,
            "class_distribution": {"BENIGN": 8, "DDoS": 2}
        }, db_path=self.db_path)

        create_system_alert({
            "alert_id": "alt_raw_det",
            "source_subsystem": "DETECTION",
            "alert_type": "DETECTION_BURST_ATTACK",
            "severity": "CRITICAL",
            "title": "Raw SQL Det Alert",
            "description": "Raw Det",
            "session_id": sid_det,
            "dedup_fingerprint": "fp_raw_det"
        }, db_path=self.db_path)

        create_forecasting_session({
            "session_id": sid_fc,
            "filename": "RawFc.csv",
            "input_flows": 50,
            "windows_aggregated": 2,
            "valid_samples": 1,
            "attack_windows": 1,
            "latest_input_start": "07:00:00",
            "latest_input_end": "07:01:00",
            "latest_target_start": "07:01:00",
            "latest_target_end": "07:02:00",
            "latest_decision_score": 0.40
        }, db_path=self.db_path)

        create_system_alert({
            "alert_id": "alt_raw_fc",
            "source_subsystem": "FORECASTING",
            "alert_type": "FORECAST_SINGLE_WINDOW",
            "severity": "CRITICAL",
            "title": "Raw SQL Fc Alert",
            "description": "Raw Fc",
            "session_id": sid_fc,
            "dedup_fingerprint": "fp_raw_fc"
        }, db_path=self.db_path)

        # Execute raw SQL DELETE bypassing any Python repository function
        conn = get_db_connection(self.db_path)
        try:
            with conn:
                conn.execute("DELETE FROM detection_history WHERE session_id = ?;", (sid_det,))
                conn.execute("DELETE FROM forecasting_history WHERE session_id = ?;", (sid_fc,))

            # Confirm triggers executed inside the SQLite engine
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_raw_det'").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_raw_fc'").fetchone()[0], 0)
        finally:
            conn.close()

    # =========================================================================
    # Test F: Transaction Rollback
    # =========================================================================
    def test_f_transaction_rollback(self):
        """Rolled back transaction restores history sessions, child records, and alerts."""
        sid = "det_rollback_006"
        session_data = {
            "session_id": sid,
            "filename": "Rollback.csv",
            "total_flows": 25,
            "benign_count": 23,
            "malicious_count": 2,
            "attack_rate": 8.0,
            "class_distribution": {"BENIGN": 23, "PortScan": 2}
        }
        threat_records = [
            {"flow_index": 3, "predicted_label": "PortScan", "confidence": 0.89}
        ]
        create_detection_session(session_data, threat_records=threat_records, db_path=self.db_path)

        create_system_alert({
            "alert_id": "alt_rollback_det",
            "source_subsystem": "DETECTION",
            "alert_type": "DETECTION_FLOW_THREAT",
            "severity": "WARNING",
            "title": "Rollback Alert",
            "description": "Rollback test",
            "session_id": sid,
            "dedup_fingerprint": "fp_rollback_det"
        }, db_path=self.db_path)

        # Simulate failed transactional operation with rollback
        conn = get_db_connection(self.db_path)
        try:
            conn.execute("BEGIN TRANSACTION;")
            conn.execute("DELETE FROM detection_history WHERE session_id = ?;", (sid,))

            # Within transaction, row appears deleted
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ?", (sid,)).fetchone()[0], 0)

            # Force failure and rollback
            conn.rollback()

            # After rollback, history, threat records, and alerts MUST be fully restored
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM detection_history WHERE session_id = ?", (sid,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM detection_threat_records WHERE session_id = ?", (sid,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_alerts WHERE alert_id = 'alt_rollback_det'").fetchone()[0], 1)
        finally:
            conn.close()

    # =========================================================================
    # Test G: Existing Data and Schema Preservation
    # =========================================================================
    def test_g_existing_data_and_schema_preservation(self):
        """init_db installs triggers idempotently without altering existing records or legacy columns."""
        isolated_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        isolated_path = isolated_file.name
        isolated_file.close()

        try:
            # 1. Create a legacy table with existing data
            conn = sqlite3.connect(isolated_path)
            conn.execute("""
            CREATE TABLE system_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                alert_level TEXT,
                attack_type TEXT,
                description TEXT,
                resolved INTEGER DEFAULT 0
            );
            """)
            conn.execute("""
            INSERT INTO system_alerts (timestamp, alert_level, attack_type, description, resolved)
            VALUES ('2026-11-20 12:00:00', 'CRITICAL', 'DDoS', 'Existing legacy alert', 0);
            """)
            conn.commit()
            conn.close()

            # 2. Run init_db (runs migration + trigger installation)
            init_db(isolated_path)

            # 3. Verify triggers installed
            conn = get_db_connection(isolated_path)
            try:
                cur = conn.cursor()
                cur.execute("SELECT name FROM sqlite_master WHERE type = 'trigger';")
                trigger_names = [r["name"] for r in cur.fetchall()]
                self.assertIn("trg_cascade_delete_detection_alerts", trigger_names)
                self.assertIn("trg_cascade_delete_forecasting_alerts", trigger_names)

                # 4. Verify existing record preserved
                cur.execute("SELECT alert_id, severity, description FROM system_alerts WHERE id = 1;")
                row = cur.fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["alert_id"], "legacy_1")
                self.assertEqual(row["severity"], "CRITICAL")
                self.assertEqual(row["description"], "Existing legacy alert")

                # 5. Verify all columns present
                cur.execute("PRAGMA table_info(system_alerts);")
                col_names = [r["name"] for r in cur.fetchall()]
                for expected_col in ["id", "alert_id", "source_subsystem", "alert_type", "severity", "session_id", "dedup_fingerprint"]:
                    self.assertIn(expected_col, col_names)
            finally:
                conn.close()

            # 6. Verify idempotent execution (running init_db again does not fail)
            init_db(isolated_path)

        finally:
            for ext in ("", "-wal", "-shm"):
                p = isolated_path + ext
                if os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass


if __name__ == "__main__":
    unittest.main()
