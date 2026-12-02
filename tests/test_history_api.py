"""
Integration and Unit Tests for History Service and REST API Integration (Phase 7.4.3).

Verifies:
1. Automatic detection result persistence upon successful POST /api/detect.
2. Complete summary metrics calculation (flows, benign, malicious, attack rate, distribution, top attack).
3. Detailed threat record capping at 1,000 entries.
4. Automatic forecasting result persistence upon successful POST /api/forecast/upload.
5. Granular 60-second window records persistence and timeline parameters.
6. JSON forecasting persistence decision (in-memory by default, persistent with save_history=true).
7. Persistence failure tolerance (graceful fallback with persistence_warning without breaking inference).
8. History summary metrics endpoint (GET /api/history/summary).
9. Detection history listing, search, status filtering, and pagination (GET /api/history/detection).
10. Detection session detail retrieval and capping indicator (GET /api/history/detection/<id>).
11. Detection session cascading deletion (DELETE /api/history/detection/<id>).
12. Forecasting history listing, search, status filtering, and pagination (GET /api/history/forecasting).
13. Forecasting session detail retrieval with window timeline records (GET /api/history/forecasting/<id>).
14. Forecasting session cascading deletion (DELETE /api/history/forecasting/<id>).
15. Privacy safeguards (no raw IP addresses or raw CSV payload storage).
16. Input validation on session IDs, pagination limits, and status filters.
"""

import io
import os
import json
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from pathlib import Path
import numpy as np
import pandas as pd

from src.app import create_app
from src.config import TestingConfig, Config
from src.app.services import DetectionService, ForecastingService
from src.database.db import (
    init_db,
    get_db_connection,
    get_detection_session_detail,
    get_forecasting_session_detail,
    MAX_DETECTION_DETAIL_RECORDS,
    FROZEN_FORECASTING_THRESHOLD
)


class TestHistoryAPIIntegration(unittest.TestCase):
    """Test suite covering history persistence and REST API endpoints."""

    def setUp(self):
        """Set up isolated SQLite test database and mock services."""
        self.temp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.temp_db.name
        self.temp_db.close()
        init_db(self.db_path)

        # Mock Detection Predictor
        self.mock_det_predictor = MagicMock()
        self.mock_det_predictor.expected_features = [f"feat_{i}" for i in range(70)]
        self.mock_det_predictor.class_names = ["BENIGN", "DDoS", "PortScan"]
        self.mock_det_predictor.model = MagicMock()

        # Mock Forecasting Predictor
        self.mock_fc_predictor = MagicMock()
        self.mock_fc_predictor.expected_features = [f"fc_feat_{i}" for i in range(29)]
        self.mock_fc_predictor.threshold = FROZEN_FORECASTING_THRESHOLD
        self.mock_fc_predictor.model = MagicMock()

        # Service instances
        self.det_service = DetectionService(predictor=self.mock_det_predictor)
        self.fc_service = ForecastingService(predictor=self.mock_fc_predictor)

        # Configure test app with custom database path
        class AppTestConfig(TestingConfig):
            DATABASE = self.db_path

        self.app = create_app(
            config_class=AppTestConfig,
            detection_service=self.det_service,
            forecasting_service=self.fc_service
        )
        self.client = self.app.test_client()

        # Canonical mock records
        self.valid_flow = {f"feat_{i}": 1.0 for i in range(70)}
        self.valid_window = {f"fc_feat_{i}": 1.0 for i in range(29)}

    def tearDown(self):
        """Clean up test database."""
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except OSError:
                pass

    # =========================================================================
    # 1. Detection Persistence Tests
    # =========================================================================

    def test_detection_persistence_successful_batch(self):
        """Verify POST /api/detect automatically persists session and threat details upon success."""
        # Setup mock predictor output: 2 benign, 1 DDoS
        self.mock_det_predictor.predict.side_effect = [
            np.array([0, 1, 0]),  # decode=False (indices)
            np.array(["BENIGN", "DDoS", "BENIGN"])  # decode=True (labels)
        ]
        self.mock_det_predictor.predict_proba.return_value = np.array([
            [0.95, 0.03, 0.02],
            [0.05, 0.90, 0.05],
            [0.88, 0.06, 0.06]
        ])

        payload = {
            "filename": "Capture_Test.csv",
            "flows": [dict(self.valid_flow), dict(self.valid_flow), dict(self.valid_flow)]
        }

        res = self.client.post("/api/detect", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        self.assertEqual(data["status"], "success")
        self.assertEqual(data["count"], 3)
        self.assertTrue(data.get("history_saved"))
        session_id = data.get("session_id")
        self.assertIsNotNone(session_id)

        # Verify persisted record in SQLite
        detail = get_detection_session_detail(session_id, db_path=self.db_path)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["filename"], "Capture_Test.csv")
        self.assertEqual(detail["total_flows"], 3)
        self.assertEqual(detail["benign_count"], 2)
        self.assertEqual(detail["malicious_count"], 1)
        self.assertAlmostEqual(detail["attack_rate"], 33.33, places=2)
        self.assertEqual(detail["top_attack_type"], "DDoS")
        self.assertEqual(detail["analysis_status"], "COMPLETED")
        self.assertEqual(detail["class_distribution"], {"BENIGN": 2, "DDoS": 1})

        # Verify child threat records
        threats = detail["threat_records"]
        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0]["flow_index"], 1)
        self.assertEqual(threats[0]["predicted_label"], "DDoS")
        self.assertAlmostEqual(threats[0]["confidence"], 0.90, places=2)
        self.assertFalse(detail["threats_capped"])

    def test_detection_threat_capping_limit(self):
        """Verify detailed threat records are capped at 1,000 while master retains complete count."""
        threat_count = 1050
        labels = ["PortScan"] * threat_count
        indices = [2] * threat_count
        probas = np.array([[0.05, 0.05, 0.90]] * threat_count)

        self.mock_det_predictor.predict.side_effect = [
            np.array(indices),
            np.array(labels)
        ]
        self.mock_det_predictor.predict_proba.return_value = probas

        flows = [dict(self.valid_flow) for _ in range(threat_count)]
        payload = {"filename": "Heavy_Scan.csv", "flows": flows}

        res = self.client.post("/api/detect", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data.get("history_saved"))
        sid = data["session_id"]

        detail = get_detection_session_detail(sid, db_path=self.db_path)
        self.assertEqual(detail["total_flows"], 1050)
        self.assertEqual(detail["malicious_count"], 1050)
        self.assertEqual(len(detail["threat_records"]), MAX_DETECTION_DETAIL_RECORDS)
        self.assertTrue(detail["threats_capped"])

    def test_detection_persistence_failure_tolerance(self):
        """Verify that database persistence failure does not break successful inference."""
        self.mock_det_predictor.predict.side_effect = [
            np.array([0]),
            np.array(["BENIGN"])
        ]
        self.mock_det_predictor.predict_proba.return_value = np.array([[0.99, 0.01, 0.00]])

        # Force persistence failure via mock
        with patch.object(self.det_service, "persist_session", return_value=(False, None, "Database locked")):
            res = self.client.post("/api/detect", json={"flow": self.valid_flow})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            # Inference succeeded
            self.assertEqual(data["status"], "success")
            self.assertEqual(data["count"], 1)
            # History saved is False with warning
            self.assertFalse(data.get("history_saved"))
            self.assertIn("persistence_warning", data)

    # =========================================================================
    # 2. Forecasting Persistence Tests
    # =========================================================================

    def test_forecast_upload_persistence(self):
        """Verify POST /api/forecast/upload persists master and window records upon success."""
        # Load exact 29 features from metadata for ForecastingAggregator compatibility
        meta_path = Path("models/saved_models/forecasting/forecasting_model_metadata.json")
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.mock_fc_predictor.expected_features = meta["feature_names"]

        # Create minimal 3-window CSV
        flows = []
        for i in range(3):
            flows.append({
                "Timestamp": f"07/07/2017 09:0{i}:10",
                "Flow Duration": 100000,
                "Total Fwd Packets": 10 * (i + 1),
                "Total Backward Packets": 5 * (i + 1),
                "Total Length of Fwd Packets": 1000 * (i + 1),
                "Total Length of Bwd Packets": 500 * (i + 1),
                "Flow Packets/s": 100 * (i + 1),
                "SYN Flag Count": i,
                "RST Flag Count": 0,
                "PSH Flag Count": 1,
                "Destination Port": "80",
                "Source IP": f"192.168.1.{i+1}",
                "Destination IP": "10.0.0.1"
            })
        df = pd.DataFrame(flows)
        csv_buf = io.BytesIO()
        df.to_csv(csv_buf, index=False)
        csv_buf.seek(0)

        # Mock forecasting predictor for 1 valid sample
        self.mock_fc_predictor.predict.return_value = np.array([1])
        self.mock_fc_predictor.predict_proba.return_value = np.array([0.15])

        data = {"file": (csv_buf, "capture_upload.csv")}
        res = self.client.post("/api/forecast/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        resp_data = res.get_json()

        self.assertEqual(resp_data["status"], "success")
        self.assertTrue(resp_data.get("history_saved"))
        sid = resp_data["session_id"]
        self.assertIsNotNone(sid)

        # Verify persisted forecasting history
        detail = get_forecasting_session_detail(sid, db_path=self.db_path)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["filename"], "capture_upload.csv")
        self.assertEqual(detail["valid_samples"], 1)
        self.assertEqual(detail["attack_windows"], 1)
        self.assertEqual(detail["applied_threshold"], 0.12)
        self.assertEqual(detail["latest_forecast_status"], "ATTACK FORECAST")
        self.assertEqual(detail["analysis_status"], "COMPLETED")

        # Verify window records
        w_records = detail["window_records"]
        self.assertEqual(len(w_records), 1)
        self.assertEqual(w_records[0]["window_index"], 0)
        self.assertEqual(w_records[0]["model_decision_score"], 0.15)
        self.assertEqual(w_records[0]["attack_forecast"], 1)

    def test_forecast_json_persistence_decision(self):
        """Verify POST /api/forecast does not persist by default, but persists when save_history=true."""
        self.mock_fc_predictor.predict.return_value = np.array([0])
        self.mock_fc_predictor.predict_proba.return_value = np.array([0.05])

        # Case A: Default request without save_history
        payload_default = {"window": self.valid_window}
        res_default = self.client.post("/api/forecast", json=payload_default)
        self.assertEqual(res_default.status_code, 200)
        data_default = res_default.get_json()
        self.assertEqual(data_default["status"], "success")
        # No session_id or history_saved injected
        self.assertNotIn("session_id", data_default)

        # Verify DB is still empty of forecasting sessions
        conn = get_db_connection(self.db_path)
        count = conn.execute("SELECT COUNT(*) FROM forecasting_history").fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

        # Case B: Explicit save_history=true
        payload_persistent = {
            "window": self.valid_window,
            "save_history": True,
            "filename": "custom_probe.json"
        }
        res_persist = self.client.post("/api/forecast", json=payload_persistent)
        self.assertEqual(res_persist.status_code, 200)
        data_persist = res_persist.get_json()
        self.assertTrue(data_persist.get("history_saved"))
        sid = data_persist.get("session_id")
        self.assertIsNotNone(sid)

        # Verify row created in SQLite
        detail = get_forecasting_session_detail(sid, db_path=self.db_path)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["filename"], "custom_probe.json")

    # =========================================================================
    # 3. History REST API Endpoints Tests
    # =========================================================================

    def test_get_history_summary_endpoint(self):
        """Verify GET /api/history/summary returns aggregated metrics across both subsystems."""
        # 1. Cold start check
        res = self.client.get("/api/history/summary")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "success")
        summary = data["summary"]
        self.assertEqual(summary["overall"]["total_audit_sessions"], 0)
        self.assertEqual(summary["detection"]["total_flows"], 0)
        self.assertEqual(summary["forecasting"]["total_windows"], 0)

        # 2. Populate 1 detection and 1 forecasting session
        self.mock_det_predictor.predict.side_effect = [np.array([0]), np.array(["BENIGN"])]
        self.mock_det_predictor.predict_proba.return_value = np.array([[0.95, 0.05, 0.00]])
        self.client.post("/api/detect", json={"flow": self.valid_flow})

        self.mock_fc_predictor.predict.return_value = np.array([0])
        self.mock_fc_predictor.predict_proba.return_value = np.array([0.05])
        self.client.post("/api/forecast", json={"window": self.valid_window, "save_history": True})

        # 3. Re-check summary
        res2 = self.client.get("/api/history/summary")
        self.assertEqual(res2.status_code, 200)
        summary2 = res2.get_json()["summary"]
        self.assertEqual(summary2["overall"]["total_audit_sessions"], 2)
        self.assertEqual(summary2["detection"]["total_sessions"], 1)
        self.assertEqual(summary2["forecasting"]["total_sessions"], 1)

    def test_detection_history_listing_and_filtering(self):
        """Verify GET /api/history/detection with pagination, status filtering, and search."""
        # Insert 3 sessions: 2 clean, 1 with attack
        self.mock_det_predictor.predict.side_effect = [
            np.array([0]), np.array(["BENIGN"]),
            np.array([1]), np.array(["DDoS"]),
            np.array([0]), np.array(["BENIGN"])
        ]
        self.mock_det_predictor.predict_proba.side_effect = [
            np.array([[0.95, 0.05, 0.00]]),
            np.array([[0.05, 0.95, 0.00]]),
            np.array([[0.90, 0.10, 0.00]])
        ]

        self.client.post("/api/detect", json={"filename": "Monday-Clean.csv", "flow": self.valid_flow})
        self.client.post("/api/detect", json={"filename": "Wednesday-Attack.csv", "flow": self.valid_flow})
        self.client.post("/api/detect", json={"filename": "Friday-Clean.csv", "flow": self.valid_flow})

        # Test listing with limit=2
        r_page1 = self.client.get("/api/history/detection?page=1&limit=2")
        self.assertEqual(r_page1.status_code, 200)
        p1_data = r_page1.get_json()
        self.assertEqual(p1_data["total_records"], 3)
        self.assertEqual(len(p1_data["records"]), 2)
        self.assertEqual(p1_data["page"], 1)
        self.assertEqual(p1_data["total_pages"], 2)

        # Test filter THREATS_ONLY
        r_threats = self.client.get("/api/history/detection?status=THREATS_ONLY")
        self.assertEqual(r_threats.status_code, 200)
        t_data = r_threats.get_json()
        self.assertEqual(t_data["total_records"], 1)
        self.assertEqual(t_data["records"][0]["filename"], "Wednesday-Attack.csv")

        # Test filter CLEAN_ONLY
        r_clean = self.client.get("/api/history/detection?status=CLEAN_ONLY")
        self.assertEqual(r_clean.status_code, 200)
        c_data = r_clean.get_json()
        self.assertEqual(c_data["total_records"], 2)

        # Test search
        r_search = self.client.get("/api/history/detection?search=Monday")
        self.assertEqual(r_search.status_code, 200)
        s_data = r_search.get_json()
        self.assertEqual(s_data["total_records"], 1)
        self.assertEqual(s_data["records"][0]["filename"], "Monday-Clean.csv")

    def test_detection_session_detail_and_cascading_deletion(self):
        """Verify GET and DELETE /api/history/detection/<session_id>."""
        self.mock_det_predictor.predict.side_effect = [
            np.array([1]), np.array(["PortScan"])
        ]
        self.mock_det_predictor.predict_proba.return_value = np.array([[0.05, 0.05, 0.90]])

        res = self.client.post("/api/detect", json={"filename": "Scan.csv", "flow": self.valid_flow})
        sid = res.get_json()["session_id"]

        # GET detail
        r_det = self.client.get(f"/api/history/detection/{sid}")
        self.assertEqual(r_det.status_code, 200)
        detail = r_det.get_json()["session"]
        self.assertEqual(detail["session_id"], sid)
        self.assertEqual(len(detail["threat_records"]), 1)

        # DELETE session
        r_del = self.client.delete(f"/api/history/detection/{sid}")
        self.assertEqual(r_del.status_code, 200)
        self.assertEqual(r_del.get_json()["status"], "success")

        # GET again -> 404
        r_det2 = self.client.get(f"/api/history/detection/{sid}")
        self.assertEqual(r_det2.status_code, 404)

        # Verify child threat rows and alerts were cascade-deleted
        conn = get_db_connection(self.db_path)
        child_count = conn.execute("SELECT COUNT(*) FROM detection_threat_records WHERE session_id = ?", (sid,)).fetchone()[0]
        alert_count = conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ?", (sid,)).fetchone()[0]
        conn.close()
        self.assertEqual(child_count, 0)
        self.assertEqual(alert_count, 0)

        # DELETE again -> 404
        r_del2 = self.client.delete(f"/api/history/detection/{sid}")
        self.assertEqual(r_del2.status_code, 404)

    def test_forecasting_history_detail_and_cascading_deletion(self):
        """Verify GET and DELETE /api/history/forecasting/<session_id>."""
        self.mock_fc_predictor.predict.return_value = np.array([1])
        self.mock_fc_predictor.predict_proba.return_value = np.array([0.22])

        res = self.client.post(
            "/api/forecast",
            json={"window": self.valid_window, "save_history": True, "filename": "Alert_Run.json"}
        )
        sid = res.get_json()["session_id"]

        # GET detail
        r_detail = self.client.get(f"/api/history/forecasting/{sid}")
        self.assertEqual(r_detail.status_code, 200)
        sess = r_detail.get_json()["session"]
        self.assertEqual(sess["session_id"], sid)
        self.assertEqual(len(sess["window_records"]), 1)
        self.assertEqual(sess["window_records"][0]["model_decision_score"], 0.22)

        # DELETE session
        r_del = self.client.delete(f"/api/history/forecasting/{sid}")
        self.assertEqual(r_del.status_code, 200)

        # GET detail -> 404
        r_detail2 = self.client.get(f"/api/history/forecasting/{sid}")
        self.assertEqual(r_detail2.status_code, 404)

        # Verify child windows and alerts were cascade-deleted
        conn = get_db_connection(self.db_path)
        child_count = conn.execute("SELECT COUNT(*) FROM forecasting_window_records WHERE session_id = ?", (sid,)).fetchone()[0]
        alert_count = conn.execute("SELECT COUNT(*) FROM system_alerts WHERE session_id = ?", (sid,)).fetchone()[0]
        conn.close()
        self.assertEqual(child_count, 0)
        self.assertEqual(alert_count, 0)

    def test_invalid_session_ids_rejected(self):
        """Verify invalid or malicious session identifiers are rejected with 400 ValidationError."""
        bad_ids = [
            "id with spaces!",
            "id;DROP TABLE detection_history;",
            "bad$id",
            "bad@id",
            "a" * 150  # Too long
        ]
        for bid in bad_ids:
            r1 = self.client.get(f"/api/history/detection/{bid}")
            self.assertEqual(r1.status_code, 400)
            self.assertEqual(r1.get_json()["error_type"], "ValidationError")

            r2 = self.client.delete(f"/api/history/forecasting/{bid}")
            self.assertEqual(r2.status_code, 400)
            self.assertEqual(r2.get_json()["error_type"], "ValidationError")

    def test_no_ip_addresses_stored(self):
        """Verify database schema contains no IP address columns and stores no raw network payloads."""
        conn = get_db_connection(self.db_path)
        cursor = conn.cursor()

        history_tables = [
            "detection_history",
            "detection_threat_records",
            "forecasting_history",
            "forecasting_window_records"
        ]

        for table in history_tables:
            cursor.execute(f"PRAGMA table_info({table});")
            columns = [row[1].lower() for row in cursor.fetchall()]
            self.assertNotIn("source_ip", columns, f"Privacy leak: source_ip found in {table}")
            self.assertNotIn("src_ip", columns, f"Privacy leak: src_ip found in {table}")
            self.assertNotIn("destination_ip", columns, f"Privacy leak: destination_ip found in {table}")
            self.assertNotIn("dest_ip", columns, f"Privacy leak: dest_ip found in {table}")
            self.assertNotIn("raw_payload", columns, f"Privacy leak: raw_payload found in {table}")

        conn.close()

    def test_forecast_score_terminology_consistency(self):
        """Verify model_decision_score is consistently present across API and persistence."""
        self.mock_fc_predictor.predict.return_value = np.array([1])
        self.mock_fc_predictor.predict_proba.return_value = np.array([0.18])

        # Test POST /api/forecast response keys
        res = self.client.post("/api/forecast", json={"window": self.valid_window, "save_history": True})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        pred = data["predictions"][0]

        # Both model_decision_score and attack_probability are present with identical value
        self.assertIn("model_decision_score", pred)
        self.assertIn("attack_probability", pred)
        self.assertEqual(pred["model_decision_score"], 0.18)
        self.assertEqual(pred["attack_probability"], 0.18)
        sid = data["session_id"]

        # Check detail from DB
        detail = get_forecasting_session_detail(sid, db_path=self.db_path)
        self.assertEqual(detail["latest_decision_score"], 0.18)
        self.assertEqual(detail["window_records"][0]["model_decision_score"], 0.18)

    def test_forecast_json_opt_in_strict_boolean_validation(self):
        """Verify strict boolean validation on save_history and rejection of ambiguous values."""
        self.mock_fc_predictor.predict.return_value = np.array([0])
        self.mock_fc_predictor.predict_proba.return_value = np.array([0.05])

        # Ambiguous query parameters must be rejected with 400 ValidationError
        ambiguous_queries = ["maybe", "yes", "truth", "2", "none", "true1"]
        for aq in ambiguous_queries:
            r = self.client.post(f"/api/forecast?save_history={aq}", json={"window": self.valid_window})
            self.assertEqual(r.status_code, 400, f"Expected 400 for query save_history={aq}")
            self.assertEqual(r.get_json()["error_type"], "ValidationError")

        # Ambiguous body values must be rejected with 400 ValidationError
        ambiguous_bodies = ["maybe", "yes", "truth", 2, -1, "2", ["true"], {"val": True}]
        for ab in ambiguous_bodies:
            payload = {"window": self.valid_window, "save_history": ab}
            r = self.client.post("/api/forecast", json=payload)
            self.assertEqual(r.status_code, 400, f"Expected 400 for body save_history={ab}")
            self.assertEqual(r.get_json()["error_type"], "ValidationError")

        # Conflicting query parameter and body values must be rejected
        r_conflict = self.client.post(
            "/api/forecast?save_history=true",
            json={"window": self.valid_window, "save_history": False}
        )
        self.assertEqual(r_conflict.status_code, 400)
        self.assertEqual(r_conflict.get_json()["error_type"], "ValidationError")

        # Valid false options must succeed without creating history
        valid_false_cases = [
            ("/api/forecast?save_history=false", {"window": self.valid_window}),
            ("/api/forecast?save_history=0", {"window": self.valid_window}),
            ("/api/forecast", {"window": self.valid_window, "save_history": False}),
            ("/api/forecast", {"window": self.valid_window, "save_history": 0}),
            ("/api/forecast", {"window": self.valid_window, "save_history": "false"}),
            ("/api/forecast", {"window": self.valid_window, "save_history": "0"}),
        ]
        for url, body in valid_false_cases:
            r = self.client.post(url, json=body)
            self.assertEqual(r.status_code, 200)
            self.assertNotIn("session_id", r.get_json())

        # Valid true options must succeed and create history
        valid_true_cases = [
            ("/api/forecast?save_history=1", {"window": self.valid_window}),
            ("/api/forecast?save_history=true", {"window": self.valid_window}),
            ("/api/forecast", {"window": self.valid_window, "save_history": True}),
            ("/api/forecast", {"window": self.valid_window, "save_history": 1}),
            ("/api/forecast", {"window": self.valid_window, "save_history": "true"}),
            ("/api/forecast", {"window": self.valid_window, "save_history": "1"}),
        ]
        for url, body in valid_true_cases:
            r = self.client.post(url, json=body)
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.get_json().get("history_saved"))
            self.assertIsNotNone(r.get_json().get("session_id"))

    def test_forecast_upload_persistence_failure_tolerance(self):
        """Verify forecasting upload handles database persistence failures gracefully without breaking inference."""
        meta_path = Path("models/saved_models/forecasting/forecasting_model_metadata.json")
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.mock_fc_predictor.expected_features = meta["feature_names"]

        flows = []
        for i in range(3):
            flows.append({
                "Timestamp": f"07/07/2017 09:0{i}:10",
                "Flow Duration": 100000,
                "Total Fwd Packets": 10 * (i + 1),
                "Total Backward Packets": 5 * (i + 1),
                "Total Length of Fwd Packets": 1000 * (i + 1),
                "Total Length of Bwd Packets": 500 * (i + 1),
                "Flow Packets/s": 100 * (i + 1),
                "SYN Flag Count": i,
                "RST Flag Count": 0,
                "PSH Flag Count": 1,
                "Destination Port": "80",
                "Source IP": f"192.168.1.{i+1}",
                "Destination IP": "10.0.0.1"
            })
        df = pd.DataFrame(flows)
        csv_buf = io.BytesIO()
        df.to_csv(csv_buf, index=False)
        csv_buf.seek(0)

        self.mock_fc_predictor.predict.return_value = np.array([1])
        self.mock_fc_predictor.predict_proba.return_value = np.array([0.15])

        # Mock persist_session failure
        with patch.object(self.fc_service, "persist_session", return_value=(False, None, "Disk write error")):
            data = {"file": (csv_buf, "failing_upload.csv")}
            res = self.client.post("/api/forecast/upload", data=data, content_type="multipart/form-data")
            self.assertEqual(res.status_code, 200)
            body = res.get_json()
            # Inference succeeded
            self.assertEqual(body["status"], "success")
            self.assertEqual(body["count"], 1)
            self.assertIn("latest_forecast", body)
            self.assertIn("predictions", body)
            # Persistence failed gracefully
            self.assertFalse(body.get("history_saved"))
            self.assertIn("persistence_warning", body)

    def test_detection_summary_totals_represent_all_flows_when_capped(self):
        """Verify master summary represents 100% of flows while threat records are capped at 1,000."""
        # 1,200 total: 1,050 DDoS, 150 BENIGN
        ddos_count = 1050
        benign_count = 150
        total = ddos_count + benign_count

        labels = ["DDoS"] * ddos_count + ["BENIGN"] * benign_count
        indices = [1] * ddos_count + [0] * benign_count
        probas = np.array([[0.05, 0.90, 0.05]] * ddos_count + [[0.95, 0.03, 0.02]] * benign_count)

        self.mock_det_predictor.predict.side_effect = [
            np.array(indices),
            np.array(labels)
        ]
        self.mock_det_predictor.predict_proba.return_value = probas

        flows = [dict(self.valid_flow) for _ in range(total)]
        res = self.client.post("/api/detect", json={"filename": "Mixed_Massive.csv", "flows": flows})
        self.assertEqual(res.status_code, 200)
        sid = res.get_json()["session_id"]

        detail = get_detection_session_detail(sid, db_path=self.db_path)
        self.assertEqual(detail["total_flows"], 1200)
        self.assertEqual(detail["benign_count"], 150)
        self.assertEqual(detail["malicious_count"], 1050)
        self.assertAlmostEqual(detail["attack_rate"], (1050 / 1200) * 100, places=2)
        self.assertEqual(detail["top_attack_type"], "DDoS")
        self.assertEqual(detail["class_distribution"], {"DDoS": 1050, "BENIGN": 150})
        self.assertTrue(detail["threats_capped"])
        self.assertEqual(len(detail["threat_records"]), MAX_DETECTION_DETAIL_RECORDS)


if __name__ == "__main__":
    unittest.main()
