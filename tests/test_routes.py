"""
Integration and Unit Tests for Flask Application Routes, Detection API, and Forecasting API.
Covers app initialization, health checks, single/batch detection and forecasting, validation errors,
malformed JSON, input type checking, probability normalization, threshold application, and error handling.
"""

import unittest
from unittest.mock import MagicMock
import json
import numpy as np
import pandas as pd

from src.app import create_app
from src.config import Config, TestingConfig
from src.app.services import DetectionService, ForecastingService


class TestFlaskBackend(unittest.TestCase):
    """Test suite for Flask web routes, health endpoint, detection API, and forecasting API."""

    @classmethod
    def setUpClass(cls):
        """Initialize mock services once for test suite efficiency."""
        # 1. Mock DetectionPredictor for fast, lightweight route testing
        mock_det_predictor = MagicMock()
        mock_det_predictor.expected_features = [f"Feature_{i}" for i in range(70)]
        mock_det_predictor.class_names = [
            "BENIGN", "Bot", "DDoS", "DoS GoldenEye", "DoS Hulk",
            "DoS Slowhttptest", "DoS slowloris", "FTP-Patator", "Heartbleed",
            "Infiltration", "PortScan", "SSH-Patator", "Web Attack - Brute Force",
            "Web Attack - SQL Injection", "Web Attack - XSS"
        ]
        mock_det_predictor.model = MagicMock()

        def mock_det_predict(X, decode=False):
            n = len(X) if hasattr(X, "__len__") else 1
            if decode:
                return np.array(["BENIGN"] * n)
            return np.array([0] * n)

        def mock_det_predict_proba(X):
            n = len(X) if hasattr(X, "__len__") else 1
            row = np.zeros(15, dtype=np.float32)
            row[0] = 0.95
            row[1] = 0.05
            return np.array([row] * n)

        mock_det_predictor.predict.side_effect = mock_det_predict
        mock_det_predictor.predict_proba.side_effect = mock_det_predict_proba

        cls.mock_det_service = DetectionService(predictor=mock_det_predictor)

        # 2. Mock ForecastingPredictor for fast, lightweight route testing
        mock_fc_predictor = MagicMock()
        mock_fc_predictor.expected_features = [f"fc_feat_{i}" for i in range(29)]
        mock_fc_predictor.threshold = 0.12
        mock_fc_predictor.model = MagicMock()

        def mock_fc_predict_proba(X):
            n = len(X) if hasattr(X, "__len__") else 1
            return np.array([0.08] * n, dtype=np.float64)

        def mock_fc_predict(X):
            probs = mock_fc_predict_proba(X)
            return (probs >= mock_fc_predictor.threshold).astype(int)

        mock_fc_predictor.predict.side_effect = mock_fc_predict
        mock_fc_predictor.predict_proba.side_effect = mock_fc_predict_proba

        cls.mock_fc_predictor = mock_fc_predictor
        cls.mock_fc_service = ForecastingService(predictor=mock_fc_predictor)

        # 3. Create mock app with both services wired
        cls.mock_app = create_app(
            config_class=TestingConfig,
            detection_service=cls.mock_det_service,
            forecasting_service=cls.mock_fc_service
        )
        cls.mock_client = cls.mock_app.test_client()

        # Valid mock payloads
        cls.valid_mock_flow = {f"Feature_{i}": 1.0 for i in range(70)}
        cls.valid_mock_window = {f"fc_feat_{i}": 1.0 for i in range(29)}

    # --- Application & Health Endpoint Tests ---

    def test_app_initialization(self):
        """Test Flask application initializes with expected configurations and service instances."""
        app = create_app(TestingConfig)
        self.assertTrue(app.config["TESTING"])
        self.assertIsNotNone(app.detection_service)
        self.assertIsNotNone(app.forecasting_service)

    # --- Frontend UI Route Tests (Phase 7.1) ---

    def test_overview_page_renders(self):
        """Test GET / returns 200 OK and renders the cybersecurity dashboard layout."""
        response = self.mock_client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.content_type)
        html = response.get_data(as_text=True)
        self.assertIn("Security Operations & Lookahead Threat Overview", html)
        self.assertIn("Flow Detection Engine", html)
        self.assertIn("Attack Forecasting Engine", html)
        self.assertIn("sidebar", html)
        self.assertIn("Overview", html)
        self.assertIn("Attack Detection", html)
        self.assertIn("Attack Forecasting", html)
        self.assertIn("Prediction History", html)
        self.assertIn("About Project", html)
        self.assertIn("not a confirmed attack", html)

    def test_detection_page_renders(self):
        """Test GET /detection returns 200 OK and renders detection engine view."""
        response = self.mock_client.get("/detection")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.content_type)
        html = response.get_data(as_text=True)
        self.assertIn("Network Attack Detection Engine", html)
        self.assertIn("70 Flow Statistics", html)
        self.assertIn("15 Categories", html)
        self.assertIn("/api/detect", html)

    def test_predict_page_renders(self):
        """Test GET /predict returns 200 OK and renders forecasting view."""
        response = self.mock_client.get("/predict")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.content_type)
        html = response.get_data(as_text=True)
        self.assertIn("Network Traffic Flow Threat Forecasting", html)
        self.assertIn("forecast-form", html)

    def test_history_page_renders(self):
        """Test GET /history returns 200 OK and renders prediction history view."""
        response = self.mock_client.get("/history")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.content_type)
        html = response.get_data(as_text=True)
        self.assertIn("Historical Attack & Anomaly Audit Log", html)

    def test_about_page_renders(self):
        """Test GET /about returns 200 OK and renders project architecture and disclaimers."""
        response = self.mock_client.get("/about")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.content_type)
        html = response.get_data(as_text=True)
        self.assertIn("About the Project", html)
        self.assertIn("Decoupled Detection & Forecasting", html)
        self.assertIn("CICIDS2017", html)


    def test_health_endpoint_healthy(self):
        """Test GET /api/health returns 200 OK and valid health schema when both services are ready."""
        response = self.mock_client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "healthy")
        self.assertTrue(data["detection_model_loaded"])
        self.assertEqual(data["expected_feature_count"], 70)
        self.assertEqual(data["supported_class_count"], 15)
        self.assertTrue(data["forecasting_model_loaded"])
        self.assertEqual(data["forecasting_expected_feature_count"], 29)
        self.assertEqual(data["forecasting_threshold"], 0.12)
        # Verify no filesystem paths are leaked
        self.assertNotIn("path", str(data).lower())
        self.assertNotIn("models/saved_models", str(data))

    def test_health_endpoint_degraded_when_detection_unloaded(self):
        """Test GET /api/health returns 503 degraded when detection model is unloaded."""
        unloaded_det = DetectionService(predictor=None)
        app = create_app(
            config_class=TestingConfig,
            detection_service=unloaded_det,
            forecasting_service=self.mock_fc_service
        )
        client = app.test_client()

        response = client.get("/api/health")
        self.assertEqual(response.status_code, 503)
        data = response.get_json()
        self.assertEqual(data["status"], "degraded")
        self.assertFalse(data["detection_model_loaded"])
        self.assertTrue(data["forecasting_model_loaded"])

    def test_health_endpoint_degraded_when_forecasting_unloaded(self):
        """Test GET /api/health returns 503 degraded when forecasting model is unloaded."""
        unloaded_fc = ForecastingService(predictor=None)
        app = create_app(
            config_class=TestingConfig,
            detection_service=self.mock_det_service,
            forecasting_service=unloaded_fc
        )
        client = app.test_client()

        response = client.get("/api/health")
        self.assertEqual(response.status_code, 503)
        data = response.get_json()
        self.assertEqual(data["status"], "degraded")
        self.assertTrue(data["detection_model_loaded"])
        self.assertFalse(data["forecasting_model_loaded"])

    def test_metrics_endpoint_flat_schema(self):
        """Test GET /api/metrics returns 200 OK and valid flat JSON schema for dashboard."""
        response = self.mock_client.get("/api/metrics")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("total_flows_inspected", data)
        self.assertIn("attacks_detected", data)
        self.assertIn("normal_flows", data)
        self.assertIn("attack_distribution", data)
        self.assertIn("risk_level", data)
        # Ensure it does not wrap in data.metrics
        self.assertNotIn("metrics", data)

    def test_metrics_endpoint_cold_start_values(self):
        """Test GET /api/metrics returns honest zero/nominal state during cold start."""
        response = self.mock_client.get("/api/metrics")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["total_flows_inspected"], 0)
        self.assertEqual(data["attacks_detected"], 0)
        self.assertEqual(data["normal_flows"], 0)
        self.assertEqual(data["attack_distribution"], {})
        self.assertEqual(data["risk_level"], "NOMINAL")

    def test_independent_service_when_detection_unloaded(self):
        """Confirm that if detection service is unready, forecasting continues serving 200 OK."""
        unloaded_det = DetectionService(predictor=None)
        app = create_app(
            config_class=TestingConfig,
            detection_service=unloaded_det,
            forecasting_service=self.mock_fc_service
        )
        client = app.test_client()

        # Detection endpoint must return 503
        r_det = client.post("/api/detect", json={"flow": self.valid_mock_flow})
        self.assertEqual(r_det.status_code, 503)
        self.assertEqual(r_det.get_json()["error_type"], "ServiceUnavailable")

        # Forecasting endpoint must continue to succeed with 200 OK
        r_fc = client.post("/api/forecast", json={"window": self.valid_mock_window})
        self.assertEqual(r_fc.status_code, 200)
        self.assertEqual(r_fc.get_json()["status"], "success")

    def test_independent_service_when_forecasting_unloaded(self):
        """Confirm that if forecasting service is unready, detection continues serving 200 OK."""
        unloaded_fc = ForecastingService(predictor=None)
        app = create_app(
            config_class=TestingConfig,
            detection_service=self.mock_det_service,
            forecasting_service=unloaded_fc
        )
        client = app.test_client()

        # Forecasting endpoint must return 503
        r_fc = client.post("/api/forecast", json={"window": self.valid_mock_window})
        self.assertEqual(r_fc.status_code, 503)
        self.assertEqual(r_fc.get_json()["error_type"], "ServiceUnavailable")

        # Detection endpoint must continue to succeed with 200 OK
        r_det = client.post("/api/detect", json={"flow": self.valid_mock_flow})
        self.assertEqual(r_det.status_code, 200)
        self.assertEqual(r_det.get_json()["status"], "success")

    # --- Detection API Tests (Regression Verification) ---

    def test_detect_endpoint_single_flow(self):
        """Test POST /api/detect with single flow object."""
        payload = {"flow": self.valid_mock_flow}
        response = self.mock_client.post("/api/detect", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["count"], 1)
        pred = data["predictions"][0]
        self.assertEqual(pred["index"], 0)
        self.assertEqual(pred["predicted_label"], "BENIGN")
        self.assertEqual(pred["confidence"], 0.95)
        self.assertFalse(pred["is_attack"])

    def test_detect_endpoint_batch_flows(self):
        """Test POST /api/detect with batch of flows."""
        flows = [dict(self.valid_mock_flow), dict(self.valid_mock_flow)]
        payload = {"flows": flows}
        response = self.mock_client.post("/api/detect", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["count"], 2)
        self.assertEqual(len(data["predictions"]), 2)
        self.assertEqual(data["predictions"][0]["index"], 0)
        self.assertEqual(data["predictions"][1]["index"], 1)

    def test_detect_endpoint_missing_required_features(self):
        """Test POST /api/detect returns 400 when required features are missing."""
        incomplete_flow = {"Destination Port": 80}
        response = self.mock_client.post("/api/detect", json={"flow": incomplete_flow})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "ValidationError")

    def test_detect_endpoint_non_json_content_type(self):
        """Test POST /api/detect returns 400 when Content-Type is not application/json."""
        response = self.mock_client.post("/api/detect", data="plain text data")
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "InvalidContentType")

    def test_detect_endpoint_malformed_json_body(self):
        """Test POST /api/detect returns 400 when body contains invalid JSON."""
        response = self.mock_client.post(
            "/api/detect",
            data="{invalid: json",
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "InvalidJSON")

    def test_detect_endpoint_unloaded_model_returns_503(self):
        """Test POST /api/detect returns 503 when model service is unready."""
        unloaded_service = DetectionService(predictor=None)
        app = create_app(config_class=TestingConfig, detection_service=unloaded_service)
        client = app.test_client()

        response = client.post("/api/detect", json={"flow": self.valid_mock_flow})
        self.assertEqual(response.status_code, 503)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "ServiceUnavailable")

    # --- Forecasting API Tests ---

    def test_forecast_endpoint_single_window(self):
        """Test POST /api/forecast with single window object."""
        payload = {"window": self.valid_mock_window}
        response = self.mock_client.post("/api/forecast", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["applied_threshold"], 0.12)
        pred = data["predictions"][0]
        self.assertEqual(pred["index"], 0)
        self.assertFalse(pred["attack_forecast"])
        self.assertEqual(pred["predicted_label"], 0)
        self.assertEqual(pred["attack_probability"], 0.08)
        self.assertEqual(pred["applied_threshold"], 0.12)
        self.assertEqual(pred["forecast_target_window"], "next_chronological_60s_window")

    def test_forecast_endpoint_batch_windows(self):
        """Test POST /api/forecast with batch of temporal windows."""
        windows = [dict(self.valid_mock_window), dict(self.valid_mock_window), dict(self.valid_mock_window)]
        payload = {"windows": windows}
        response = self.mock_client.post("/api/forecast", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["count"], 3)
        self.assertEqual(len(data["predictions"]), 3)
        for i, pred in enumerate(data["predictions"]):
            self.assertEqual(pred["index"], i)
            self.assertIn("attack_forecast", pred)
            self.assertIn("attack_probability", pred)

    def test_forecast_endpoint_direct_window_and_list_payloads(self):
        """Test POST /api/forecast supports unwrapped single dict and raw list payloads."""
        # Unwrapped dict
        r1 = self.mock_client.post("/api/forecast", json=self.valid_mock_window)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["count"], 1)

        # Raw list
        r2 = self.mock_client.post("/api/forecast", json=[self.valid_mock_window, self.valid_mock_window])
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.get_json()["count"], 2)

    def test_forecast_endpoint_threshold_application(self):
        """Test threshold application: probability >= 0.12 yields attack_forecast=True."""
        # Create a mock predictor with customized probability output
        custom_predictor = MagicMock()
        custom_predictor.expected_features = [f"fc_feat_{i}" for i in range(29)]
        custom_predictor.threshold = 0.12
        custom_predictor.model = MagicMock()

        # Window 0 has 0.15 (>= 0.12, attack forecast), Window 1 has 0.05 (< 0.12, benign forecast)
        custom_predictor.predict_proba.return_value = np.array([0.15, 0.05])
        custom_predictor.predict.return_value = np.array([1, 0])

        custom_service = ForecastingService(predictor=custom_predictor)
        app = create_app(
            config_class=TestingConfig,
            detection_service=self.mock_det_service,
            forecasting_service=custom_service
        )
        client = app.test_client()

        payload = {"windows": [dict(self.valid_mock_window), dict(self.valid_mock_window)]}
        response = client.post("/api/forecast", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        preds = data["predictions"]

        # Window 0
        self.assertTrue(preds[0]["attack_forecast"])
        self.assertEqual(preds[0]["predicted_label"], 1)
        self.assertEqual(preds[0]["attack_probability"], 0.15)

        # Window 1
        self.assertFalse(preds[1]["attack_forecast"])
        self.assertEqual(preds[1]["predicted_label"], 0)
        self.assertEqual(preds[1]["attack_probability"], 0.05)

    def test_forecast_endpoint_missing_required_features(self):
        """Test POST /api/forecast returns 400 when required features are missing."""
        incomplete_window = {"fc_feat_0": 1.0}
        response = self.mock_client.post("/api/forecast", json={"window": incomplete_window})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "ValidationError")
        self.assertIn("missing", data["message"].lower())

    def test_forecast_endpoint_non_finite_values(self):
        """Test POST /api/forecast returns 400 when NaN, null, or Inf values are present."""
        # Case 1: NaN / None
        nan_window = dict(self.valid_mock_window)
        nan_window["fc_feat_0"] = None
        r1 = self.mock_client.post("/api/forecast", json={"window": nan_window})
        self.assertEqual(r1.status_code, 400)
        self.assertEqual(r1.get_json()["error_type"], "ValidationError")

        # Case 2: Infinity
        inf_window = dict(self.valid_mock_window)
        inf_window["fc_feat_0"] = float("inf")
        r2 = self.mock_client.post("/api/forecast", json={"window": inf_window})
        self.assertEqual(r2.status_code, 400)
        self.assertEqual(r2.get_json()["error_type"], "ValidationError")

    def test_forecast_endpoint_non_numeric_values(self):
        """Test POST /api/forecast returns 400 when feature values cannot be converted to float."""
        bad_window = dict(self.valid_mock_window)
        bad_window["fc_feat_0"] = "not_a_number"
        response = self.mock_client.post("/api/forecast", json={"window": bad_window})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "ValidationError")

    def test_forecast_endpoint_non_json_content_type(self):
        """Test POST /api/forecast returns 400 when Content-Type is not application/json."""
        response = self.mock_client.post("/api/forecast", data="not json")
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["error_type"], "InvalidContentType")

    def test_forecast_endpoint_malformed_json_body(self):
        """Test POST /api/forecast returns 400 when body contains malformed JSON."""
        response = self.mock_client.post(
            "/api/forecast",
            data="{bad: json",
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["error_type"], "InvalidJSON")

    def test_forecast_endpoint_empty_windows_list(self):
        """Test POST /api/forecast returns 400 when windows array is empty."""
        response = self.mock_client.post("/api/forecast", json={"windows": []})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["error_type"], "ValidationError")

    def test_forecast_endpoint_incorrect_input_types(self):
        """Test POST /api/forecast returns 400 when window items are not dictionaries."""
        response = self.mock_client.post("/api/forecast", json={"windows": ["not a dict"]})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertEqual(data["error_type"], "ValidationError")

    def test_forecast_endpoint_unloaded_model_returns_503(self):
        """Test POST /api/forecast returns 503 when forecasting model service is unready."""
        unloaded_fc = ForecastingService(predictor=None)
        app = create_app(
            config_class=TestingConfig,
            detection_service=self.mock_det_service,
            forecasting_service=unloaded_fc
        )
        client = app.test_client()

        response = client.post("/api/forecast", json={"window": self.valid_mock_window})
        self.assertEqual(response.status_code, 503)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "ServiceUnavailable")

    # --- Error Handlers & Web Routes ---

    def test_centralized_404_error_handler(self):
        """Test requesting nonexistent endpoint returns centralized JSON 404."""
        response = self.mock_client.get("/nonexistent/endpoint")
        self.assertEqual(response.status_code, 404)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "NotFound")

    def test_centralized_405_error_handler(self):
        """Test requesting endpoint with disallowed method returns centralized JSON 405."""
        response = self.mock_client.delete("/api/health")
        self.assertEqual(response.status_code, 405)
        data = response.get_json()
        self.assertEqual(data["status"], "error")
        self.assertEqual(data["error_type"], "MethodNotAllowed")

    def test_legacy_routes_preserved(self):
        """Test existing web and status routes remain operational."""
        self.assertEqual(self.mock_client.get("/").status_code, 200)
        self.assertEqual(self.mock_client.get("/predict").status_code, 200)
        self.assertEqual(self.mock_client.get("/history").status_code, 200)
        self.assertEqual(self.mock_client.get("/api/status").status_code, 200)


class TestFlaskProductionModelIntegration(unittest.TestCase):
    """Integration test verifying Flask initializes and executes against live frozen models."""

    @classmethod
    def setUpClass(cls):
        cls.app = create_app(Config)
        cls.client = cls.app.test_client()
        with open(Config.DETECTION_FEATURES_PATH, "r", encoding="utf-8") as f:
            cls.det_feature_names = json.load(f)["features"]
        with open(Config.FORECASTING_METADATA_PATH, "r", encoding="utf-8") as f:
            cls.fc_feature_names = json.load(f)["feature_names"]

    def test_live_health_endpoint(self):
        """Verify production detection and forecasting models load and report healthy via live endpoint."""
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "healthy")
        self.assertTrue(data["detection_model_loaded"])
        self.assertEqual(data["expected_feature_count"], 70)
        self.assertEqual(data["supported_class_count"], 15)
        self.assertTrue(data["forecasting_model_loaded"])
        self.assertEqual(data["forecasting_expected_feature_count"], 29)
        self.assertEqual(data["forecasting_threshold"], 0.12)

    def test_live_detect_endpoint(self):
        """Verify real flow inference executes through /api/detect."""
        flow = {feat: 0.0 for feat in self.det_feature_names}
        flow["Destination Port"] = 80.0
        flow["Flow Duration"] = 50000.0

        response = self.client.post("/api/detect", json={"flow": flow})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["count"], 1)
        pred = data["predictions"][0]
        self.assertIn("predicted_label", pred)
        self.assertIn("confidence", pred)
        self.assertEqual(len(pred["class_probabilities"]), 15)

    def test_live_forecast_endpoint(self):
        """Verify real temporal window inference executes through /api/forecast."""
        window = {feat: 1.0 for feat in self.fc_feature_names}
        response = self.client.post("/api/forecast", json={"window": window})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["applied_threshold"], 0.12)
        pred = data["predictions"][0]
        self.assertEqual(pred["index"], 0)
        self.assertIn("attack_forecast", pred)
        self.assertIsInstance(pred["attack_forecast"], bool)
        self.assertIn("predicted_label", pred)
        self.assertIn(pred["predicted_label"], [0, 1])
        self.assertIn("attack_probability", pred)
        self.assertGreaterEqual(pred["attack_probability"], 0.0)
        self.assertLessEqual(pred["attack_probability"], 1.0)
        self.assertEqual(pred["applied_threshold"], 0.12)
        self.assertEqual(pred["forecast_target_window"], "next_chronological_60s_window")

    def test_live_forecast_batch(self):
        """Verify real batch temporal window inference preserves ordering."""
        window1 = {feat: 1.0 for feat in self.fc_feature_names}
        window2 = {feat: 2.0 for feat in self.fc_feature_names}
        response = self.client.post("/api/forecast", json={"windows": [window1, window2]})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["predictions"][0]["index"], 0)
        self.assertEqual(data["predictions"][1]["index"], 1)


class TestRunLaunchOptions(unittest.TestCase):
    """Verify safe single-process Flask launch flags preserve dev defaults."""

    def test_default_preserves_debug_reloader(self):
        import run as app_runner

        opts = app_runner.resolve_launch_options(argv=[], environ={})
        self.assertEqual(opts["host"], "127.0.0.1")
        self.assertEqual(opts["port"], 5000)
        self.assertTrue(opts["debug"])
        self.assertTrue(opts["use_reloader"])
        self.assertFalse(opts["live_mode"])

    def test_no_reload_disables_reloader_only(self):
        import run as app_runner

        opts = app_runner.resolve_launch_options(argv=["--no-reload"], environ={})
        self.assertTrue(opts["debug"])
        self.assertFalse(opts["use_reloader"])
        self.assertTrue(opts["threaded"])
        self.assertFalse(opts["live_mode"])

    def test_live_flag_and_env_force_single_process(self):
        import run as app_runner

        cli_opts = app_runner.resolve_launch_options(argv=["--live", "--port", "5050"], environ={})
        self.assertEqual(cli_opts["port"], 5050)
        self.assertFalse(cli_opts["debug"])
        self.assertFalse(cli_opts["use_reloader"])
        self.assertTrue(cli_opts["threaded"])
        self.assertTrue(cli_opts["live_mode"])

        env_opts = app_runner.resolve_launch_options(argv=[], environ={"LIVE_CAPTURE": "1"})
        self.assertFalse(env_opts["debug"])
        self.assertFalse(env_opts["use_reloader"])
        self.assertTrue(env_opts["live_mode"])


if __name__ == "__main__":
    unittest.main()
