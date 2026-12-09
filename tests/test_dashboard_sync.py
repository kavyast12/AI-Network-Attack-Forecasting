"""
Comprehensive Integration and Unit Tests for Dashboard Telemetry & Synchronization.
Tests get_dashboard_telemetry_metrics and GET /api/metrics endpoint:
- Empty database state (cold start)
- Database with detection sessions
- Database with forecasting sessions
- Mixed detection and forecasting records (dimensional separation without double-counting)
- Multi-class attack distribution aggregation
- System alerts integration and threat level derivation
- API response flat schema compatibility
- Strict test database isolation from production database
"""

import unittest
import tempfile
import os
import json
import sqlite3
from pathlib import Path

from src.database.db import (
    init_db,
    create_detection_session,
    create_forecasting_session,
    create_system_alerts_batch,
    get_dashboard_telemetry_metrics
)
from src.app import create_app
from src.config import TestingConfig


class TestDashboardTelemetry(unittest.TestCase):
    """Test suite for get_dashboard_telemetry_metrics repository function and /api/metrics endpoint."""

    def setUp(self):
        """Create a dedicated temporary SQLite database file for complete isolation."""
        self.temp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.temp_db.name
        self.temp_db.close()
        init_db(self.db_path)

        # Snapshot real DB file size/mtime to guarantee zero mutation
        self.real_db_path = Path("src/database/network_forecasting.db")
        self.real_db_stat_before = self.real_db_path.stat() if self.real_db_path.exists() else None

    def tearDown(self):
        """Clean up temporary database file after test execution."""
        try:
            if os.path.exists(self.db_path):
                os.remove(self.db_path)
        except OSError:
            pass

        # Verify real database was untouched
        if self.real_db_stat_before and self.real_db_path.exists():
            stat_after = self.real_db_path.stat()
            self.assertEqual(
                self.real_db_stat_before.st_size,
                stat_after.st_size,
                "CRITICAL: Real database size was modified during test run!"
            )

    def test_1_empty_database_returns_honest_zero_baseline(self):
        """Verify cold-start / empty database returns genuine zeros, empty distribution, and NOMINAL status."""
        metrics = get_dashboard_telemetry_metrics(db_path=self.db_path)

        self.assertEqual(metrics["total_flows_inspected"], 0)
        self.assertEqual(metrics["attacks_detected"], 0)
        self.assertEqual(metrics["normal_flows"], 0)
        self.assertEqual(metrics["attack_distribution"], {})
        self.assertEqual(metrics["forecasted_attack_windows"], 0)
        self.assertEqual(metrics["risk_level"], "NOMINAL")
        self.assertEqual(metrics["telemetry_metadata"]["detection_sessions"], 0)
        self.assertEqual(metrics["telemetry_metadata"]["forecasting_sessions"], 0)
        self.assertEqual(metrics["telemetry_metadata"]["forecasting_input_flows"], 0)
        self.assertEqual(metrics["telemetry_metadata"]["unread_alerts_total"], 0)
        self.assertEqual(metrics["temporal_trend"], [])
        self.assertEqual(metrics["recent_activity"], [])

    def test_2_database_with_detection_sessions(self):
        """Verify detection session records populate flows, benign/malicious counts, and attack distribution."""
        session_1 = {
            "session_id": "det_test_001",
            "filename": "capture_1.csv",
            "total_flows": 100,
            "benign_count": 80,
            "malicious_count": 20,
            "attack_rate": 20.0,
            "class_distribution": {"BENIGN": 80, "DDoS": 15, "PortScan": 5},
            "top_attack_type": "DDoS",
            "model_identification": "Random Forest",
            "analysis_status": "COMPLETED"
        }
        session_2 = {
            "session_id": "det_test_002",
            "filename": "capture_2.csv",
            "total_flows": 200,
            "benign_count": 180,
            "malicious_count": 20,
            "attack_rate": 10.0,
            "class_distribution": {"BENIGN": 180, "DDoS": 10, "Bot": 10},
            "top_attack_type": "DDoS",
            "model_identification": "Random Forest",
            "analysis_status": "COMPLETED"
        }
        create_detection_session(session_1, db_path=self.db_path)
        create_detection_session(session_2, db_path=self.db_path)

        metrics = get_dashboard_telemetry_metrics(db_path=self.db_path)

        self.assertEqual(metrics["total_flows_inspected"], 300)
        self.assertEqual(metrics["normal_flows"], 260)
        self.assertEqual(metrics["attacks_detected"], 40)
        self.assertEqual(metrics["forecasted_attack_windows"], 0)
        # Aggregated non-BENIGN distribution
        self.assertEqual(metrics["attack_distribution"]["DDoS"], 25)
        self.assertEqual(metrics["attack_distribution"]["PortScan"], 5)
        self.assertEqual(metrics["attack_distribution"]["Bot"], 10)
        self.assertNotIn("BENIGN", metrics["attack_distribution"])
        self.assertEqual(metrics["telemetry_metadata"]["detection_sessions"], 2)
        # Attacks detected > 0 with no alerts raises status to ELEVATED
        self.assertEqual(metrics["risk_level"], "ELEVATED")

    def test_3_database_with_forecasting_sessions(self):
        """Verify forecasting sessions populate attack windows and metadata without inflating flow counts."""
        fc_session = {
            "session_id": "fc_test_001",
            "filename": "timeseries_traffic.csv",
            "input_flows": 5000,
            "windows_aggregated": 10,
            "valid_samples": 8,
            "attack_windows": 3,
            "attack_window_rate": 37.5,
            "latest_input_start": "2017-07-07 09:00:00",
            "latest_input_end": "2017-07-07 09:01:00",
            "latest_target_start": "2017-07-07 09:01:00",
            "latest_target_end": "2017-07-07 09:02:00",
            "latest_decision_score": 0.45,
            "applied_threshold": 0.12,
            "latest_forecast_status": "ATTACK FORECAST",
            "model_identification": "Balanced RF",
            "analysis_status": "COMPLETED"
        }
        create_forecasting_session(fc_session, db_path=self.db_path)

        metrics = get_dashboard_telemetry_metrics(db_path=self.db_path)

        # Forecasting flows must NOT be counted as retrospective detection flows
        self.assertEqual(metrics["total_flows_inspected"], 0)
        self.assertEqual(metrics["attacks_detected"], 0)
        self.assertEqual(metrics["forecasted_attack_windows"], 3)
        self.assertEqual(metrics["telemetry_metadata"]["forecasting_sessions"], 1)
        self.assertEqual(metrics["telemetry_metadata"]["forecasting_input_flows"], 5000)
        self.assertEqual(metrics["telemetry_metadata"]["forecasting_windows_aggregated"], 10)
        self.assertEqual(len(metrics["temporal_trend"]), 1)
        self.assertEqual(metrics["temporal_trend"][0]["decision_score"], 0.45)
        self.assertEqual(metrics["temporal_trend"][0]["status"], "ATTACK FORECAST")
        self.assertEqual(metrics["risk_level"], "ELEVATED")

    def test_4_mixed_detection_and_forecasting_records(self):
        """Confirm dimensional separation: flow counts and window counts are tracked in designated fields."""
        det_session = {
            "session_id": "det_mix_001",
            "filename": "flows.csv",
            "total_flows": 1000,
            "benign_count": 950,
            "malicious_count": 50,
            "attack_rate": 5.0,
            "class_distribution": {"BENIGN": 950, "DDoS": 50},
            "top_attack_type": "DDoS",
            "model_identification": "RF",
            "analysis_status": "COMPLETED"
        }
        fc_session = {
            "session_id": "fc_mix_001",
            "filename": "windows.csv",
            "input_flows": 25000,
            "windows_aggregated": 20,
            "valid_samples": 18,
            "attack_windows": 6,
            "attack_window_rate": 33.33,
            "latest_input_start": "2017-07-07 09:00:00",
            "latest_input_end": "2017-07-07 09:01:00",
            "latest_target_start": "2017-07-07 09:01:00",
            "latest_target_end": "2017-07-07 09:02:00",
            "latest_decision_score": 0.28,
            "applied_threshold": 0.12,
            "latest_forecast_status": "ATTACK FORECAST",
            "model_identification": "Balanced RF",
            "analysis_status": "COMPLETED"
        }
        create_detection_session(det_session, db_path=self.db_path)
        create_forecasting_session(fc_session, db_path=self.db_path)

        metrics = get_dashboard_telemetry_metrics(db_path=self.db_path)

        # Flow detection card strictly reflects retrospective triage
        self.assertEqual(metrics["total_flows_inspected"], 1000)
        self.assertEqual(metrics["attacks_detected"], 50)
        self.assertEqual(metrics["normal_flows"], 950)

        # Forecasted card strictly reflects lookahead temporal windows (no double counting)
        self.assertEqual(metrics["forecasted_attack_windows"], 6)

        # Metadata records both cleanly
        self.assertEqual(metrics["telemetry_metadata"]["detection_sessions"], 1)
        self.assertEqual(metrics["telemetry_metadata"]["forecasting_sessions"], 1)
        self.assertEqual(metrics["telemetry_metadata"]["forecasting_input_flows"], 25000)

    def test_5_threat_level_derivation_from_alerts(self):
        """Verify threat level rules: CRITICAL when unread critical alerts exist; ELEVATED on warnings."""
        # Baseline with benign flows
        det = {
            "session_id": "det_clean",
            "filename": "clean.csv",
            "total_flows": 100,
            "benign_count": 100,
            "malicious_count": 0,
            "attack_rate": 0.0,
            "class_distribution": {"BENIGN": 100},
            "analysis_status": "COMPLETED",
            "model_identification": "RF"
        }
        create_detection_session(det, db_path=self.db_path)
        m_base = get_dashboard_telemetry_metrics(db_path=self.db_path)
        self.assertEqual(m_base["risk_level"], "NOMINAL")

        # Add WARNING alert -> ELEVATED
        alert_warn = [{
            "alert_id": "alt_warn_01",
            "source_subsystem": "DETECTION",
            "alert_type": "THRESHOLD_EXCEEDED",
            "severity": "WARNING",
            "alert_level": "WARNING",
            "title": "Moderate Traffic Burst",
            "description": "Notice",
            "is_read": 0,
            "dedup_fingerprint": "fp_warn_01"
        }]
        create_system_alerts_batch(alert_warn, db_path=self.db_path)
        m_warn = get_dashboard_telemetry_metrics(db_path=self.db_path)
        self.assertEqual(m_warn["risk_level"], "ELEVATED")

        # Add CRITICAL alert -> CRITICAL
        alert_crit = [{
            "alert_id": "alt_crit_01",
            "source_subsystem": "DETECTION",
            "alert_type": "BURST_ATTACK",
            "severity": "CRITICAL",
            "alert_level": "CRITICAL",
            "title": "Severe DDoS Infiltration",
            "description": "Critical Alert",
            "is_read": 0,
            "dedup_fingerprint": "fp_crit_01"
        }]
        create_system_alerts_batch(alert_crit, db_path=self.db_path)
        m_crit = get_dashboard_telemetry_metrics(db_path=self.db_path)
        self.assertEqual(m_crit["risk_level"], "CRITICAL")
        self.assertEqual(m_crit["telemetry_metadata"]["unread_alerts_critical"], 1)
        self.assertEqual(m_crit["telemetry_metadata"]["unread_alerts_warning"], 1)
        self.assertEqual(len(m_crit["recent_activity"]), 2)

    def test_6_api_endpoint_integration_with_test_db(self):
        """Verify GET /api/metrics endpoint returns status 200 and accurate database-backed JSON schema."""
        # Populate test records
        det_session = {
            "session_id": "det_api_001",
            "filename": "web_attack.csv",
            "total_flows": 500,
            "benign_count": 480,
            "malicious_count": 20,
            "attack_rate": 4.0,
            "class_distribution": {"BENIGN": 480, "Web Attack - XSS": 15, "SQL Injection": 5},
            "top_attack_type": "Web Attack - XSS",
            "model_identification": "RF Classifier",
            "analysis_status": "COMPLETED"
        }
        fc_session = {
            "session_id": "fc_api_001",
            "filename": "netflow_stream.csv",
            "input_flows": 12000,
            "windows_aggregated": 8,
            "valid_samples": 6,
            "attack_windows": 2,
            "attack_window_rate": 33.33,
            "latest_input_start": "2017-07-07 09:00:00",
            "latest_input_end": "2017-07-07 09:01:00",
            "latest_target_start": "2017-07-07 09:01:00",
            "latest_target_end": "2017-07-07 09:02:00",
            "latest_decision_score": 0.18,
            "applied_threshold": 0.12,
            "latest_forecast_status": "ATTACK FORECAST",
            "model_identification": "Balanced RF",
            "analysis_status": "COMPLETED"
        }
        create_detection_session(det_session, db_path=self.db_path)
        create_forecasting_session(fc_session, db_path=self.db_path)

        # Configure custom testing app pointing strictly to self.db_path
        class CustomTestConfig(TestingConfig):
            DATABASE = self.db_path

        app = create_app(CustomTestConfig)
        client = app.test_client()

        res = client.get("/api/metrics")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        # Validate flat fields expected by dashboard.js
        self.assertEqual(data["total_flows_inspected"], 500)
        self.assertEqual(data["attacks_detected"], 20)
        self.assertEqual(data["normal_flows"], 480)
        self.assertEqual(data["forecasted_attack_windows"], 2)
        self.assertEqual(data["attack_distribution"]["Web Attack - XSS"], 15)
        self.assertEqual(data["attack_distribution"]["SQL Injection"], 5)
        self.assertEqual(data["risk_level"], "ELEVATED")
        self.assertIn("telemetry_metadata", data)
        self.assertIn("temporal_trend", data)
        self.assertIn("recent_activity", data)


if __name__ == "__main__":
    unittest.main()
