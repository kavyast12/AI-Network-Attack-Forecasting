"""
Unit and Integration Tests for History Database Foundation (Phase 7.4.2).

Verifies:
1. Schema initialization and index creation.
2. Legacy table preservation (attack_predictions, system_alerts).
3. Detection session creation and detail capping (max 1,000 threats).
4. Forecasting session creation and window record persistence.
5. Accurate field naming (model_decision_score).
6. Foreign key enforcement and cascading deletion.
7. Atomic transaction rollback on detail insertion failure.
8. History pagination, searching, and filtering for detection and forecasting.
9. Global summary metrics calculation.
10. Database restart persistence across connection cycles.
"""

import unittest
import tempfile
import os
import json
import sqlite3
from typing import Dict, Any, List

from src.database.db import (
    init_db,
    get_db_connection,
    create_detection_session,
    get_detection_history,
    get_detection_session_detail,
    delete_detection_session,
    create_forecasting_session,
    get_forecasting_history,
    get_forecasting_session_detail,
    delete_forecasting_session,
    get_history_summary_metrics,
    get_dashboard_telemetry_metrics,
    create_system_alert,
    MAX_DETECTION_DETAIL_RECORDS,
    FROZEN_FORECASTING_THRESHOLD
)


class TestDatabaseFoundation(unittest.TestCase):
    """Test suite covering SQLite schema, repository functions, and transaction integrity."""

    def setUp(self):
        """Create a temporary isolated SQLite file for each test method."""
        self.temp_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.temp_file.name
        self.temp_file.close()
        init_db(self.db_path)

    def tearDown(self):
        """Clean up temporary test database."""
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except OSError:
                pass

    # -------------------------------------------------------------------------
    # 1. Schema & Table Initialization
    # -------------------------------------------------------------------------
    def test_init_db_creates_all_tables_and_preserves_legacy(self):
        """Verify init_db creates all 6 tables and indexes without error."""
        conn = get_db_connection(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [t[0] for t in cursor.fetchall()]
        conn.close()

        # Legacy tables preserved
        self.assertIn("attack_predictions", tables)
        self.assertIn("system_alerts", tables)

        # New history tables created
        self.assertIn("detection_history", tables)
        self.assertIn("detection_threat_records", tables)
        self.assertIn("forecasting_history", tables)
        self.assertIn("forecasting_window_records", tables)

    def test_indexes_created(self):
        """Verify required indexes for fast searching and foreign key lookup exist."""
        conn = get_db_connection(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='index';")
        indexes = [i[0] for i in cursor.fetchall()]
        conn.close()

        self.assertIn("idx_detection_history_timestamp", indexes)
        self.assertIn("idx_detection_history_session_id", indexes)
        self.assertIn("idx_detection_threats_session", indexes)
        self.assertIn("idx_forecasting_history_timestamp", indexes)
        self.assertIn("idx_forecasting_history_session_id", indexes)
        self.assertIn("idx_forecasting_windows_session", indexes)

    # -------------------------------------------------------------------------
    # 2. Detection History Repository Tests
    # -------------------------------------------------------------------------
    def test_create_detection_session_basic(self):
        """Verify creating a basic detection session with summary metrics."""
        session_data = {
            "session_id": "det_test_001",
            "filename": "Thursday-WorkingHours.csv",
            "total_flows": 5000,
            "benign_count": 4850,
            "malicious_count": 150,
            "attack_rate": 3.0,
            "class_distribution": {"BENIGN": 4850, "DDoS": 100, "PortScan": 50},
            "top_attack_type": "DDoS",
            "model_identification": "Random Forest Classifier (100 Trees, 70 Features)",
            "analysis_status": "COMPLETED"
        }

        sid = create_detection_session(session_data, db_path=self.db_path)
        self.assertEqual(sid, "det_test_001")

        detail = get_detection_session_detail("det_test_001", db_path=self.db_path)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["filename"], "Thursday-WorkingHours.csv")
        self.assertEqual(detail["total_flows"], 5000)
        self.assertEqual(detail["benign_count"], 4850)
        self.assertEqual(detail["malicious_count"], 150)
        self.assertEqual(detail["attack_rate"], 3.0)
        self.assertIsInstance(detail["class_distribution"], dict)
        self.assertEqual(detail["class_distribution"]["DDoS"], 100)
        self.assertEqual(len(detail["threat_records"]), 0)
        self.assertFalse(detail["threats_capped"])

    def test_detection_threat_records_capping(self):
        """Verify detailed threat records are capped at exactly 1,000 while master retains complete count."""
        # Generate 1,050 threats
        threat_count = 1050
        threat_records = [
            {
                "flow_index": i,
                "predicted_label": "PortScan" if i % 2 == 0 else "DDoS",
                "confidence": 0.95,
                "top_alternatives": [{"class": "BENIGN", "prob": 0.05}]
            }
            for i in range(threat_count)
        ]

        session_data = {
            "session_id": "det_capped_002",
            "filename": "Large-Attack.csv",
            "total_flows": 10000,
            "benign_count": 10000 - threat_count,
            "malicious_count": threat_count, # 1,050 complete count in summary
            "attack_rate": 10.5,
            "class_distribution": {"BENIGN": 8950, "PortScan": 525, "DDoS": 525},
            "top_attack_type": "PortScan",
            "analysis_status": "COMPLETED"
        }

        create_detection_session(session_data, threat_records=threat_records, db_path=self.db_path)

        detail = get_detection_session_detail("det_capped_002", db_path=self.db_path)
        self.assertIsNotNone(detail)
        # Master summary reports genuine full count
        self.assertEqual(detail["malicious_count"], 1050)
        # Detail records strictly capped at 1,000
        self.assertEqual(len(detail["threat_records"]), MAX_DETECTION_DETAIL_RECORDS)
        self.assertEqual(len(detail["threat_records"]), 1000)
        # Indicator flag confirms capping
        self.assertTrue(detail["threats_capped"])

    def test_detection_transaction_rollback_on_failure(self):
        """Verify transaction rolls back completely if a detail record insertion fails."""
        session_data = {
            "session_id": "det_fail_003",
            "filename": "Test-Rollback.csv",
            "total_flows": 100,
            "benign_count": 98,
            "malicious_count": 2,
            "attack_rate": 2.0,
            "class_distribution": {"BENIGN": 98, "DDoS": 2}
        }

        # Corrupt threat record (missing flow_index -> raises KeyError)
        bad_threat_records = [
            {"flow_index": 1, "predicted_label": "DDoS", "confidence": 0.90},
            {"predicted_label": "DDoS", "confidence": 0.90} # missing flow_index
        ]

        with self.assertRaises(KeyError):
            create_detection_session(session_data, threat_records=bad_threat_records, db_path=self.db_path)

        # Verify master record was NOT inserted due to rollback
        detail = get_detection_session_detail("det_fail_003", db_path=self.db_path)
        self.assertIsNone(detail)

    def test_detection_cascading_deletion(self):
        """Verify deleting a detection session cascade-deletes all associated child threat records."""
        threat_records = [
            {"flow_index": 1, "predicted_label": "Bot", "confidence": 0.88},
            {"flow_index": 2, "predicted_label": "Bot", "confidence": 0.92}
        ]
        session_data = {
            "session_id": "det_del_004",
            "filename": "Botnet.csv",
            "total_flows": 50,
            "benign_count": 48,
            "malicious_count": 2,
            "attack_rate": 4.0,
            "class_distribution": {"BENIGN": 48, "Bot": 2}
        }

        create_detection_session(session_data, threat_records=threat_records, db_path=self.db_path)
        create_system_alert({
            "alert_id": "alt_del_test_004",
            "source_subsystem": "DETECTION",
            "alert_type": "DETECTION_BURST_ATTACK",
            "severity": "WARNING",
            "title": "Bot Detected",
            "description": "2 Bot flows",
            "session_id": "det_del_004",
            "dedup_fingerprint": "fp_det_del_004"
        }, db_path=self.db_path)

        # Confirm 2 threat records and 1 alert exist
        conn = get_db_connection(self.db_path)
        count_before = conn.execute("SELECT COUNT(*) FROM detection_threat_records WHERE session_id = 'det_del_004'").fetchone()[0]
        alert_before = conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = 'det_del_004'").fetchone()[0]
        self.assertEqual(count_before, 2)
        self.assertEqual(alert_before, 1)
        conn.close()

        # Delete session
        deleted = delete_detection_session("det_del_004", db_path=self.db_path)
        self.assertTrue(deleted)

        # Confirm master, child records, and alerts are completely gone
        self.assertIsNone(get_detection_session_detail("det_del_004", db_path=self.db_path))
        conn = get_db_connection(self.db_path)
        count_after = conn.execute("SELECT COUNT(*) FROM detection_threat_records WHERE session_id = 'det_del_004'").fetchone()[0]
        alert_after = conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = 'det_del_004'").fetchone()[0]
        self.assertEqual(count_after, 0)
        self.assertEqual(alert_after, 0)
        conn.close()

    # -------------------------------------------------------------------------
    # 3. Forecasting History Repository Tests
    # -------------------------------------------------------------------------
    def test_create_forecasting_session_and_window_records(self):
        """Verify creating a forecasting session with granular 60-second window records."""
        window_records = [
            {
                "window_index": 0,
                "window_timestamp": "2017-07-05 10:02:00",
                "target_window_start": "2017-07-05 10:03:00",
                "target_window_end": "2017-07-05 10:04:00",
                "model_decision_score": 0.05,
                "attack_forecast": 0,
                "predicted_label": 0
            },
            {
                "window_index": 1,
                "window_timestamp": "2017-07-05 10:03:00",
                "target_window_start": "2017-07-05 10:04:00",
                "target_window_end": "2017-07-05 10:05:00",
                "model_decision_score": 0.22,
                "attack_forecast": 1,
                "predicted_label": 1
            }
        ]

        session_data = {
            "session_id": "fc_test_001",
            "filename": "Friday-DDos.csv",
            "input_flows": 125000,
            "windows_aggregated": 4,
            "valid_samples": 2,
            "attack_windows": 1,
            "attack_window_rate": 50.0,
            "latest_input_start": "2017-07-05 10:03:00",
            "latest_input_end": "2017-07-05 10:04:00",
            "latest_target_start": "2017-07-05 10:04:00",
            "latest_target_end": "2017-07-05 10:05:00",
            "latest_decision_score": 0.22,
            "applied_threshold": FROZEN_FORECASTING_THRESHOLD,
            "latest_forecast_status": "ATTACK FORECAST",
            "model_identification": "Random Forest Balanced (100 Trees, 29 Temporal Features)",
            "analysis_status": "COMPLETED",
            "diagnostics_json": {"windows_aggregated": 4, "valid_samples": 2, "gaps_detected": 0}
        }

        sid = create_forecasting_session(session_data, window_records=window_records, db_path=self.db_path)
        self.assertEqual(sid, "fc_test_001")

        detail = get_forecasting_session_detail("fc_test_001", db_path=self.db_path)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["filename"], "Friday-DDos.csv")
        self.assertEqual(detail["input_flows"], 125000)
        self.assertEqual(detail["windows_aggregated"], 4)
        self.assertEqual(detail["valid_samples"], 2)
        self.assertEqual(detail["attack_windows"], 1)
        self.assertEqual(detail["latest_decision_score"], 0.22)
        self.assertEqual(detail["applied_threshold"], 0.12)
        self.assertEqual(detail["latest_forecast_status"], "ATTACK FORECAST")
        self.assertIsInstance(detail["diagnostics_json"], dict)

        # Verify child window records
        self.assertEqual(len(detail["window_records"]), 2)
        w0 = detail["window_records"][0]
        self.assertEqual(w0["window_index"], 0)
        self.assertEqual(w0["model_decision_score"], 0.05)
        self.assertEqual(w0["attack_forecast"], 0)

        w1 = detail["window_records"][1]
        self.assertEqual(w1["window_index"], 1)
        self.assertEqual(w1["model_decision_score"], 0.22)
        self.assertEqual(w1["attack_forecast"], 1)

    def test_forecasting_transaction_rollback_on_failure(self):
        """Verify transaction rolls back completely if a window record insertion fails."""
        session_data = {
            "session_id": "fc_fail_002",
            "filename": "Rollback-Test.csv",
            "input_flows": 500,
            "windows_aggregated": 3,
            "valid_samples": 1,
            "attack_windows": 0,
            "latest_input_start": "10:00:00",
            "latest_input_end": "10:01:00",
            "latest_target_start": "10:01:00",
            "latest_target_end": "10:02:00",
            "latest_decision_score": 0.02
        }

        # Corrupt record missing target_window_start
        bad_window_records = [
            {"window_index": 0, "window_timestamp": "10:00:00", "target_window_end": "10:02:00"}
        ]

        with self.assertRaises(KeyError):
            create_forecasting_session(session_data, window_records=bad_window_records, db_path=self.db_path)

        # Verify master record was NOT inserted due to rollback
        detail = get_forecasting_session_detail("fc_fail_002", db_path=self.db_path)
        self.assertIsNone(detail)

    def test_forecasting_cascading_deletion(self):
        """Verify deleting a forecasting session cascade-deletes all associated child window records."""
        window_records = [
            {
                "window_index": 0,
                "window_timestamp": "10:00:00",
                "target_window_start": "10:01:00",
                "target_window_end": "10:02:00",
                "model_decision_score": 0.04,
                "attack_forecast": 0,
                "predicted_label": 0
            }
        ]
        session_data = {
            "session_id": "fc_del_003",
            "filename": "ToDelete.csv",
            "input_flows": 200,
            "windows_aggregated": 3,
            "valid_samples": 1,
            "attack_windows": 0,
            "latest_input_start": "10:00:00",
            "latest_input_end": "10:01:00",
            "latest_target_start": "10:01:00",
            "latest_target_end": "10:02:00",
            "latest_decision_score": 0.04
        }

        create_forecasting_session(session_data, window_records=window_records, db_path=self.db_path)
        create_system_alert({
            "alert_id": "alt_del_fc_003",
            "source_subsystem": "FORECASTING",
            "alert_type": "FORECAST_SINGLE_WINDOW",
            "severity": "WARNING",
            "title": "FC Alert",
            "description": "Single window",
            "session_id": "fc_del_003",
            "dedup_fingerprint": "fp_fc_del_003"
        }, db_path=self.db_path)

        conn = get_db_connection(self.db_path)
        w_before = conn.execute("SELECT COUNT(*) FROM forecasting_window_records WHERE session_id = 'fc_del_003'").fetchone()[0]
        a_before = conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = 'fc_del_003'").fetchone()[0]
        self.assertEqual(w_before, 1)
        self.assertEqual(a_before, 1)
        conn.close()

        deleted = delete_forecasting_session("fc_del_003", db_path=self.db_path)
        self.assertTrue(deleted)

        self.assertIsNone(get_forecasting_session_detail("fc_del_003", db_path=self.db_path))
        conn = get_db_connection(self.db_path)
        w_after = conn.execute("SELECT COUNT(*) FROM forecasting_window_records WHERE session_id = 'fc_del_003'").fetchone()[0]
        a_after = conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = 'fc_del_003'").fetchone()[0]
        self.assertEqual(w_after, 0)
        self.assertEqual(a_after, 0)
        conn.close()

    # -------------------------------------------------------------------------
    # 4. Pagination & Search Tests
    # -------------------------------------------------------------------------
    def test_detection_pagination_and_search(self):
        """Verify detection history pagination, page sizing, and text search."""
        for i in range(25):
            fname = f"Wednesday-Capture-{i:02d}.csv" if i % 2 == 0 else f"Thursday-WebAttacks-{i:02d}.csv"
            create_detection_session(
                {
                    "session_id": f"det_page_{i:02d}",
                    "filename": fname,
                    "total_flows": 1000 + i,
                    "benign_count": 1000,
                    "malicious_count": i,
                    "attack_rate": (i / (1000 + i)) * 100,
                    "class_distribution": {"BENIGN": 1000, "Attack": i}
                },
                db_path=self.db_path
            )

        # Page 1 with size 10
        res_p1 = get_detection_history(page=1, page_size=10, db_path=self.db_path)
        self.assertEqual(res_p1["total_records"], 25)
        self.assertEqual(res_p1["total_pages"], 3)
        self.assertEqual(len(res_p1["records"]), 10)

        # Page 3 with size 10 (remaining 5)
        res_p3 = get_detection_history(page=3, page_size=10, db_path=self.db_path)
        self.assertEqual(len(res_p3["records"]), 5)

        # Search by filename
        res_search = get_detection_history(search="WebAttacks", db_path=self.db_path)
        self.assertEqual(res_search["total_records"], 12)

        # Filter by threats only
        res_threats = get_detection_history(status="THREATS_ONLY", db_path=self.db_path)
        self.assertEqual(res_threats["total_records"], 24) # index 0 has 0 malicious_count

    def test_forecasting_pagination_and_search(self):
        """Verify forecasting history pagination and status filtering."""
        for i in range(15):
            is_attack = i >= 10
            create_forecasting_session(
                {
                    "session_id": f"fc_page_{i:02d}",
                    "filename": f"Capture-{i:02d}.csv",
                    "input_flows": 500,
                    "windows_aggregated": 5,
                    "valid_samples": 3,
                    "attack_windows": 2 if is_attack else 0,
                    "latest_input_start": "10:00:00",
                    "latest_input_end": "10:01:00",
                    "latest_target_start": "10:01:00",
                    "latest_target_end": "10:02:00",
                    "latest_decision_score": 0.25 if is_attack else 0.03
                },
                db_path=self.db_path
            )

        res_p1 = get_forecasting_history(page=1, page_size=5, db_path=self.db_path)
        self.assertEqual(res_p1["total_records"], 15)
        self.assertEqual(res_p1["total_pages"], 3)
        self.assertEqual(len(res_p1["records"]), 5)

        # Filter by threats only (attack_windows > 0)
        res_threats = get_forecasting_history(status="THREATS_ONLY", db_path=self.db_path)
        self.assertEqual(res_threats["total_records"], 5)

        # Filter by clean only (attack_windows = 0)
        res_clean = get_forecasting_history(status="CLEAN_ONLY", db_path=self.db_path)
        self.assertEqual(res_clean["total_records"], 10)

    # -------------------------------------------------------------------------
    # 5. Global Summary Aggregation
    # -------------------------------------------------------------------------
    def test_get_history_summary_metrics(self):
        """Verify summary metrics aggregate across detection and forecasting tables accurately."""
        # Empty DB initial state
        empty_metrics = get_history_summary_metrics(db_path=self.db_path)
        self.assertEqual(empty_metrics["detection"]["total_sessions"], 0)
        self.assertEqual(empty_metrics["forecasting"]["total_sessions"], 0)
        self.assertEqual(empty_metrics["overall"]["total_audit_sessions"], 0)

        # Add 1 Detection session
        create_detection_session(
            {
                "session_id": "det_sum_1",
                "filename": "file1.csv",
                "total_flows": 1000,
                "benign_count": 950,
                "malicious_count": 50,
                "attack_rate": 5.0,
                "class_distribution": {"BENIGN": 950, "DDoS": 50}
            },
            db_path=self.db_path
        )

        # Add 1 Forecasting session
        create_forecasting_session(
            {
                "session_id": "fc_sum_1",
                "filename": "file2.csv",
                "input_flows": 2500,
                "windows_aggregated": 6,
                "valid_samples": 4,
                "attack_windows": 2,
                "latest_input_start": "10:00:00",
                "latest_input_end": "10:01:00",
                "latest_target_start": "10:01:00",
                "latest_target_end": "10:02:00",
                "latest_decision_score": 0.35
            },
            db_path=self.db_path
        )

        metrics = get_history_summary_metrics(db_path=self.db_path)
        self.assertEqual(metrics["detection"]["total_sessions"], 1)
        self.assertEqual(metrics["detection"]["total_flows"], 1000)
        self.assertEqual(metrics["detection"]["total_attacks"], 50)

        self.assertEqual(metrics["forecasting"]["total_sessions"], 1)
        self.assertEqual(metrics["forecasting"]["total_flows"], 2500)
        self.assertEqual(metrics["forecasting"]["total_windows"], 6)
        self.assertEqual(metrics["forecasting"]["attack_windows"], 2)

        self.assertEqual(metrics["overall"]["total_audit_sessions"], 2)
        self.assertEqual(metrics["overall"]["total_flows_inspected"], 3500)
        self.assertEqual(metrics["overall"]["total_threats_identified"], 52)

    def test_get_dashboard_telemetry_metrics_empty_and_populated(self):
        """Verify dashboard telemetry aggregates detection, forecasting, alerts, and trend accurately."""
        # 1. Empty initialized DB returns honest zeros and NOMINAL
        empty = get_dashboard_telemetry_metrics(db_path=self.db_path)
        self.assertEqual(empty["total_flows_inspected"], 0)
        self.assertEqual(empty["attacks_detected"], 0)
        self.assertEqual(empty["normal_flows"], 0)
        self.assertEqual(empty["attack_distribution"], {})
        self.assertEqual(empty["forecasted_attack_windows"], 0)
        self.assertEqual(empty["risk_level"], "NOMINAL")
        self.assertEqual(empty["temporal_trend"], [])
        self.assertEqual(empty["recent_activity"], [])
        self.assertIsNone(empty["latest_detection_session"])
        self.assertIsNone(empty["latest_forecasting_session"])

        # 2. Uninitialized in-memory DB safely returns cold-start payload
        uninit = get_dashboard_telemetry_metrics(db_path=":memory:")
        self.assertEqual(uninit["total_flows_inspected"], 0)
        self.assertEqual(uninit["risk_level"], "NOMINAL")
        self.assertIsNone(uninit["latest_detection_session"])
        self.assertIsNone(uninit["latest_forecasting_session"])

        # 3. Populated DB returns aggregated metrics and latest sessions
        create_detection_session(
            {
                "session_id": "det_dash_1",
                "filename": "dash.csv",
                "total_flows": 1000,
                "benign_count": 920,
                "malicious_count": 80,
                "attack_rate": 8.0,
                "class_distribution": {"BENIGN": 920, "DDoS": 60, "Bot": 20},
                "top_attack_type": "DDoS"
            },
            db_path=self.db_path
        )
        create_forecasting_session(
            {
                "session_id": "fc_dash_1",
                "filename": "fc_dash.csv",
                "input_flows": 500,
                "windows_aggregated": 5,
                "valid_samples": 3,
                "attack_windows": 2,
                "latest_input_start": "10:00:00",
                "latest_input_end": "10:01:00",
                "latest_target_start": "10:01:00",
                "latest_target_end": "10:02:00",
                "latest_decision_score": 0.28
            },
            db_path=self.db_path
        )
        create_system_alert(
            {
                "alert_id": "alt_det_dash1111",
                "source_subsystem": "DETECTION",
                "alert_type": "DETECTION_BURST_ATTACK",
                "severity": "CRITICAL",
                "title": "DDoS Burst",
                "description": "60 DDoS flows",
                "attack_type": "DDoS",
                "session_id": "det_dash_1",
                "dedup_fingerprint": "fp_dash_1"
            },
            db_path=self.db_path
        )

        populated = get_dashboard_telemetry_metrics(db_path=self.db_path)
        self.assertEqual(populated["total_flows_inspected"], 1000)
        self.assertEqual(populated["attacks_detected"], 80)
        self.assertEqual(populated["normal_flows"], 920)
        self.assertEqual(populated["attack_distribution"], {"DDoS": 60, "Bot": 20})
        self.assertEqual(populated["forecasted_attack_windows"], 2)
        self.assertEqual(populated["risk_level"], "CRITICAL")
        self.assertEqual(populated["telemetry_metadata"]["detection_sessions"], 1)
        self.assertEqual(populated["telemetry_metadata"]["forecasting_sessions"], 1)
        self.assertEqual(populated["telemetry_metadata"]["total_alerts_count"], 1)
        self.assertEqual(populated["telemetry_metadata"]["unread_alerts_critical"], 1)
        self.assertEqual(len(populated["temporal_trend"]), 1)
        self.assertEqual(populated["temporal_trend"][0]["session_id"], "fc_dash_1")
        self.assertEqual(len(populated["recent_activity"]), 1)
        self.assertEqual(populated["recent_activity"][0]["event_id"], "alt_det_dash1111")

        # Verify latest completed detection and forecasting session snapshots
        latest_det = populated["latest_detection_session"]
        self.assertIsNotNone(latest_det)
        self.assertEqual(latest_det["session_id"], "det_dash_1")
        self.assertEqual(latest_det["total_flows"], 1000)
        self.assertEqual(latest_det["malicious_count"], 80)
        self.assertTrue(bool(latest_det["timestamp"]))

        latest_fc = populated["latest_forecasting_session"]
        self.assertIsNotNone(latest_fc)
        self.assertEqual(latest_fc["session_id"], "fc_dash_1")
        self.assertEqual(latest_fc["valid_samples"], 3)
        self.assertEqual(latest_fc["attack_windows"], 2)
        self.assertEqual(latest_fc["latest_forecast_status"], "ATTACK FORECAST")
        self.assertTrue(bool(latest_fc["timestamp"]))

    def test_get_dashboard_telemetry_metrics_benign_only_and_forecasting_only(self):
        """Verify BENIGN-only detection history and forecasting-only history edge cases."""
        # Case A: BENIGN-only detection history
        benign_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        benign_path = benign_db.name
        benign_db.close()
        try:
            init_db(benign_path)
            create_detection_session(
                {
                    "session_id": "det_benign_only",
                    "filename": "clean.csv",
                    "total_flows": 250,
                    "benign_count": 250,
                    "malicious_count": 0,
                    "attack_rate": 0.0,
                    "class_distribution": {"BENIGN": 250},
                    "top_attack_type": "NONE"
                },
                db_path=benign_path
            )
            res = get_dashboard_telemetry_metrics(db_path=benign_path)
            self.assertEqual(res["total_flows_inspected"], 250)
            self.assertEqual(res["attacks_detected"], 0)
            self.assertEqual(res["normal_flows"], 250)
            self.assertEqual(res["attack_distribution"], {})
            self.assertEqual(res["forecasted_attack_windows"], 0)
            self.assertEqual(res["risk_level"], "NOMINAL")
            self.assertIsNotNone(res["latest_detection_session"])
            self.assertIsNone(res["latest_forecasting_session"])
        finally:
            for s in ("", "-wal", "-shm"):
                if os.path.exists(benign_path + s):
                    os.remove(benign_path + s)

        # Case B: Forecasting-only history (no detection sessions)
        fc_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        fc_path = fc_db.name
        fc_db.close()
        try:
            init_db(fc_path)
            create_forecasting_session(
                {
                    "session_id": "fc_only_1",
                    "filename": "fc_only.csv",
                    "input_flows": 400,
                    "windows_aggregated": 6,
                    "valid_samples": 4,
                    "attack_windows": 1,
                    "latest_input_start": "11:00:00",
                    "latest_input_end": "11:01:00",
                    "latest_target_start": "11:01:00",
                    "latest_target_end": "11:02:00",
                    "latest_decision_score": 0.18
                },
                db_path=fc_path
            )
            res = get_dashboard_telemetry_metrics(db_path=fc_path)
            self.assertEqual(res["total_flows_inspected"], 0)
            self.assertEqual(res["attacks_detected"], 0)
            self.assertEqual(res["attack_distribution"], {})
            self.assertEqual(res["forecasted_attack_windows"], 1)
            self.assertEqual(res["risk_level"], "ELEVATED")
            self.assertEqual(len(res["temporal_trend"]), 1)
            self.assertIsNone(res["latest_detection_session"])
            self.assertIsNotNone(res["latest_forecasting_session"])
            self.assertEqual(res["latest_forecasting_session"]["attack_windows"], 1)
        finally:
            for s in ("", "-wal", "-shm"):
                if os.path.exists(fc_path + s):
                    os.remove(fc_path + s)

    # -------------------------------------------------------------------------
    # 6. Database Restart Persistence
    # -------------------------------------------------------------------------
    def test_database_restart_persistence(self):
        """Verify data persists when database connection is closed and reopened."""
        create_detection_session(
            {
                "session_id": "det_persist_1",
                "filename": "Persist.csv",
                "total_flows": 200,
                "benign_count": 190,
                "malicious_count": 10,
                "attack_rate": 5.0,
                "class_distribution": {"BENIGN": 190, "Bot": 10}
            },
            db_path=self.db_path
        )

        # Reopen connection explicitly to simulate application restart
        conn = get_db_connection(self.db_path)
        row = conn.execute("SELECT session_id, filename, total_flows FROM detection_history WHERE session_id = 'det_persist_1'").fetchone()
        conn.close()

        self.assertIsNotNone(row)
        self.assertEqual(row["session_id"], "det_persist_1")
        self.assertEqual(row["filename"], "Persist.csv")
        self.assertEqual(row["total_flows"], 200)


if __name__ == "__main__":
    unittest.main()
