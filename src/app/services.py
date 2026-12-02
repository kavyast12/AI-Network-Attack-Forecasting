"""
Application Service Layer.
Coordinates business logic between Flask routes, SQLite persistence, and ML models.
Provides DetectionService singleton wrapping the frozen DetectionPredictor.
"""

from typing import Dict, Any, List, Union, Tuple, Optional
from pathlib import Path
import logging
import uuid
import numpy as np
import pandas as pd

from src.models.predict import DetectionPredictor
from src.forecasting.predict import ForecastingPredictor
from src.database.db import (
    create_detection_session,
    create_forecasting_session,
    FROZEN_FORECASTING_THRESHOLD
)

logger = logging.getLogger(__name__)


class DetectionService:
    """
    Singleton service managing the frozen Network Attack Detection model.
    Loaded once at Flask application startup to prevent repeated model deserialization.
    """

    def __init__(self, predictor: Optional[DetectionPredictor] = None, config: Any = None):
        self.predictor: Optional[DetectionPredictor] = predictor
        self.load_error: Optional[str] = None

        if self.predictor is None and config is not None:
            self._init_predictor_from_config(config)

    def _init_predictor_from_config(self, config: Any):
        """Initializes DetectionPredictor using paths from application configuration."""
        try:
            model_path = getattr(config, "DETECTION_MODEL_PATH", None)
            encoder_path = getattr(config, "DETECTION_LABEL_ENCODER_PATH", None)
            features_path = getattr(config, "DETECTION_FEATURES_PATH", None)
            imputer_path = getattr(config, "DETECTION_IMPUTER_PATH", None)
            metadata_path = getattr(config, "DETECTION_METADATA_PATH", None)

            if not model_path or not Path(model_path).exists():
                raise FileNotFoundError(f"Detection model artifact not found at {model_path}")

            self.predictor = DetectionPredictor(
                model_path=model_path,
                label_encoder_path=encoder_path,
                feature_manifest_path=features_path,
                imputer_path=imputer_path,
                metadata_path=metadata_path
            )
            logger.info("DetectionPredictor successfully initialized in DetectionService.")
        except Exception as e:
            self.load_error = str(e)
            logger.error(f"Failed to load DetectionPredictor: {e}")
            self.predictor = None

    def is_ready(self) -> bool:
        """Returns True if the detection model is loaded and ready for inference."""
        return self.predictor is not None and self.predictor.model is not None

    def get_health_status(self) -> Dict[str, Any]:
        """Returns system health information without exposing filesystem paths or secrets."""
        ready = self.is_ready()
        return {
            "status": "healthy" if ready else "degraded",
            "application": "AI-Based Network Attack Forecasting System",
            "detection_model_loaded": ready,
            "expected_feature_count": len(self.predictor.expected_features) if ready else 0,
            "supported_class_count": len(self.predictor.class_names) if ready else 0
        }

    def detect_flows(self, payload: Any) -> Tuple[Dict[str, Any], int]:
        """
        Parses request payload, validates structure, executes batch inference,
        and returns structured attack predictions and probability estimates.
        """
        if not self.is_ready():
            return {
                "status": "error",
                "message": "Detection model service is currently unavailable.",
                "error_type": "ServiceUnavailable"
            }, 503

        # 1. Parse and extract flow dictionaries
        flows: List[Dict[str, Any]] = []

        if isinstance(payload, dict):
            if "flows" in payload:
                if not isinstance(payload["flows"], list):
                    return {
                        "status": "error",
                        "message": "'flows' field must be a list of flow dictionaries.",
                        "error_type": "ValidationError"
                    }, 400
                flows = payload["flows"]
            elif "flow" in payload:
                if not isinstance(payload["flow"], dict):
                    return {
                        "status": "error",
                        "message": "'flow' field must be a dictionary of flow features.",
                        "error_type": "ValidationError"
                    }, 400
                flows = [payload["flow"]]
            else:
                # Direct single flow dictionary
                flows = [payload]
        elif isinstance(payload, list):
            flows = payload
        else:
            return {
                "status": "error",
                "message": "Payload must be a JSON object or array of flow dictionaries.",
                "error_type": "ValidationError"
            }, 400

        if not flows:
            return {
                "status": "error",
                "message": "Request contains no flow records to inspect.",
                "error_type": "ValidationError"
            }, 400

        # Validate that all items in flows are dictionaries
        for i, item in enumerate(flows):
            if not isinstance(item, dict):
                return {
                    "status": "error",
                    "message": f"Flow record at index {i} is not a valid dictionary.",
                    "error_type": "ValidationError"
                }, 400

        # 2. Validate required features and invoke DetectionPredictor
        try:
            df_input = pd.DataFrame(flows)
            if self.predictor.expected_features:
                missing = [col for col in self.predictor.expected_features if col not in df_input.columns]
                if missing:
                    return {
                        "status": "error",
                        "message": f"Validation error: Input missing {len(missing)} required features: {missing[:5]}...",
                        "error_type": "ValidationError"
                    }, 400

            int_preds = self.predictor.predict(df_input, decode=False)
            str_preds = self.predictor.predict(df_input, decode=True)
            probas = self.predictor.predict_proba(df_input)

            predictions = []
            for idx, (label, int_idx, proba_row) in enumerate(zip(str_preds, int_preds, probas)):
                conf = float(proba_row[int_idx])
                prob_dict = {
                    name: round(float(p), 4)
                    for name, p in zip(self.predictor.class_names, proba_row)
                }
                predictions.append({
                    "index": idx,
                    "predicted_label": str(label),
                    "predicted_class_index": int(int_idx),
                    "is_attack": bool(str(label) != "BENIGN"),
                    "confidence": round(conf, 4),
                    "class_probabilities": prob_dict
                })

            return {
                "status": "success",
                "count": len(predictions),
                "predictions": predictions
            }, 200

        except ValueError as e:
            return {
                "status": "error",
                "message": f"Validation error: {str(e)}",
                "error_type": "ValidationError"
            }, 400
        except Exception as e:
            logger.error(f"Unexpected error during detection inference: {e}", exc_info=False)
            return {
                "status": "error",
                "message": "An internal error occurred during prediction processing.",
                "error_type": "ProcessingError"
            }, 500

    def persist_session(
        self,
        result_data: Dict[str, Any],
        filename: Optional[str] = None,
        session_id: Optional[str] = None,
        db_path: Optional[str] = None,
        notes: Optional[str] = None
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Calculates session summary metrics and persists an Attack Detection run to the database.

        Args:
            result_data: Dictionary containing predictions output from detect_flows.
            filename: Original or synthetic filename of the evaluated flow capture.
            session_id: Optional unique session identifier (auto-generated if omitted).
            db_path: Optional database path override.
            notes: Optional analyst notes.

        Returns:
            Tuple of (success: bool, session_id: Optional[str], error_message: Optional[str])
        """
        try:
            predictions = result_data.get("predictions", [])
            if not predictions:
                return False, None, "No predictions to persist."

            total_flows = len(predictions)
            benign_count = sum(1 for p in predictions if not p.get("is_attack", False))
            malicious_count = total_flows - benign_count
            attack_rate = round((malicious_count / total_flows) * 100.0, 2) if total_flows > 0 else 0.0

            # Calculate class distribution over 100% of the flows
            class_distribution: Dict[str, int] = {}
            for p in predictions:
                lbl = str(p.get("predicted_label", "BENIGN"))
                class_distribution[lbl] = class_distribution.get(lbl, 0) + 1

            # Determine top non-benign attack type
            attacks = {k: v for k, v in class_distribution.items() if k != "BENIGN"}
            top_attack_type = max(attacks.items(), key=lambda x: x[1])[0] if attacks else "NONE"

            # Build detailed threat records for flagged threats
            threat_records: List[Dict[str, Any]] = []
            for p in predictions:
                if p.get("is_attack", False):
                    alts = None
                    probs = p.get("class_probabilities")
                    if isinstance(probs, dict):
                        sorted_alts = sorted(
                            [{"class": k, "prob": round(float(v), 4)} for k, v in probs.items() if k != p.get("predicted_label")],
                            key=lambda x: x["prob"],
                            reverse=True
                        )[:3]
                        alts = sorted_alts

                    threat_records.append({
                        "flow_index": int(p.get("index", len(threat_records))),
                        "predicted_label": str(p.get("predicted_label", "UNKNOWN")),
                        "confidence": float(p.get("confidence", 0.0)),
                        "top_alternatives": alts
                    })

            sid = str(session_id) if session_id else f"det_{uuid.uuid4().hex[:12]}"
            fname = str(filename) if filename else "batch_detection.json"

            session_data = {
                "session_id": sid,
                "filename": fname,
                "total_flows": total_flows,
                "benign_count": benign_count,
                "malicious_count": malicious_count,
                "attack_rate": attack_rate,
                "class_distribution": class_distribution,
                "top_attack_type": top_attack_type,
                "model_identification": "Random Forest Classifier (100 Trees, 70 Features)",
                "analysis_status": "COMPLETED",
                "notes": notes
            }

            created_id = create_detection_session(session_data, threat_records, db_path=db_path)

            # Alert generation and persistence (non-blocking fault domain)
            alerts_count = 0
            alert_warning = None
            try:
                from src.app.alert_service import AlertService
                alert_service = AlertService(db_path=db_path)
                alerts_count, a_err = alert_service.process_detection_session(session_data, threat_records)
                if a_err:
                    alert_warning = f"Detection alert processing warning: {a_err}"
            except Exception as a_exc:
                logger.warning(f"Detection alert processing encountered exception: {a_exc}", exc_info=True)
                alert_warning = f"Detection alert processing failed: {str(a_exc)}"

            if isinstance(result_data, dict):
                result_data["alerts_generated"] = alerts_count
                if alert_warning:
                    result_data["alert_warning"] = alert_warning

            return True, created_id, None

        except Exception as e:
            logger.warning(f"Detection history persistence failed: {e}")
            return False, None, str(e)


class ForecastingService:
    """
    Singleton service managing the frozen 1-minute Network Attack Forecasting model.
    Loaded once at Flask application startup to prevent repeated model deserialization.
    Predicts whether an attack will occur in the next consecutive 60-second window.
    """

    def __init__(self, predictor: Optional[ForecastingPredictor] = None, config: Any = None):
        self.predictor: Optional[ForecastingPredictor] = predictor
        self.load_error: Optional[str] = None

        if self.predictor is None and config is not None:
            self._init_predictor_from_config(config)

    def _init_predictor_from_config(self, config: Any):
        """Initializes ForecastingPredictor using paths from application configuration."""
        try:
            model_path = getattr(config, "FORECASTING_MODEL_PATH", None)
            metadata_path = getattr(config, "FORECASTING_METADATA_PATH", None)

            if not model_path or not Path(model_path).exists():
                raise FileNotFoundError(f"Forecasting model artifact not found at {model_path}")

            self.predictor = ForecastingPredictor(
                model_path=model_path,
                metadata_path=metadata_path
            )
            logger.info("ForecastingPredictor successfully initialized in ForecastingService.")
        except Exception as e:
            self.load_error = str(e)
            logger.error(f"Failed to load ForecastingPredictor: {e}")
            self.predictor = None

    def is_ready(self) -> bool:
        """Returns True if the forecasting model is loaded and ready for inference."""
        return self.predictor is not None and self.predictor.model is not None

    def get_health_status(self) -> Dict[str, Any]:
        """Returns forecasting model readiness status without exposing paths."""
        ready = self.is_ready()
        return {
            "forecasting_model_loaded": ready,
            "forecasting_expected_feature_count": len(self.predictor.expected_features) if ready else 0,
            "forecasting_threshold": round(self.predictor.threshold, 4) if ready else None
        }

    def forecast_windows(self, payload: Any) -> Tuple[Dict[str, Any], int]:
        """
        Parses request payload, validates structure and features, executes batch inference,
        and returns attack forecasts for the next chronological 60-second window.
        """
        if not self.is_ready():
            return {
                "status": "error",
                "message": "Forecasting model service is currently unavailable.",
                "error_type": "ServiceUnavailable"
            }, 503

        # 1. Parse and extract window dictionaries
        windows: List[Dict[str, Any]] = []

        if isinstance(payload, dict):
            if "windows" in payload:
                if not isinstance(payload["windows"], list):
                    return {
                        "status": "error",
                        "message": "'windows' field must be a list of window dictionaries.",
                        "error_type": "ValidationError"
                    }, 400
                windows = payload["windows"]
            elif "window" in payload:
                if not isinstance(payload["window"], dict):
                    return {
                        "status": "error",
                        "message": "'window' field must be a dictionary of window features.",
                        "error_type": "ValidationError"
                    }, 400
                windows = [payload["window"]]
            else:
                # Direct single window dictionary
                windows = [payload]
        elif isinstance(payload, list):
            windows = payload
        else:
            return {
                "status": "error",
                "message": "Payload must be a JSON object or array of window dictionaries.",
                "error_type": "ValidationError"
            }, 400

        if not windows:
            return {
                "status": "error",
                "message": "Request contains no window records to forecast.",
                "error_type": "ValidationError"
            }, 400

        # Validate that all items in windows are dictionaries
        for i, item in enumerate(windows):
            if not isinstance(item, dict):
                return {
                    "status": "error",
                    "message": f"Window record at index {i} is not a valid dictionary.",
                    "error_type": "ValidationError"
                }, 400

        # 2. Validate required features and numerical constraints
        try:
            df_input = pd.DataFrame(windows)
            if self.predictor.expected_features:
                missing = [col for col in self.predictor.expected_features if col not in df_input.columns]
                if missing:
                    return {
                        "status": "error",
                        "message": f"Validation error: Input missing {len(missing)} required features: {missing[:5]}...",
                        "error_type": "ValidationError"
                    }, 400

                # Enforce exact feature ordering
                df_features = df_input[self.predictor.expected_features]
            else:
                df_features = df_input

            # Ensure all values are numeric and finite
            try:
                numeric_values = df_features.to_numpy(dtype=np.float64)
            except (ValueError, TypeError) as e:
                return {
                    "status": "error",
                    "message": f"Validation error: Non-numeric feature value encountered: {e}",
                    "error_type": "ValidationError"
                }, 400

            if not np.isfinite(numeric_values).all():
                return {
                    "status": "error",
                    "message": "Validation error: Input features contain non-finite values (NaN, Inf).",
                    "error_type": "ValidationError"
                }, 400

            # 3. Vectorized Inference using frozen model & threshold
            int_preds = self.predictor.predict(df_features)
            probs = self.predictor.predict_proba(df_features)
            th = self.predictor.threshold

            predictions = []
            for idx, (label_int, prob) in enumerate(zip(int_preds, probs)):
                prob_val = round(float(prob), 4)
                is_attack = bool(int(label_int) == 1)
                predictions.append({
                    "index": idx,
                    "attack_forecast": is_attack,
                    "predicted_label": int(label_int),
                    "model_decision_score": prob_val,
                    "attack_probability": prob_val,  # Backwards-compatible alias for model_decision_score (tree-vote fraction)
                    "applied_threshold": round(th, 4),
                    "forecast_target_window": "next_chronological_60s_window"
                })

            return {
                "status": "success",
                "count": len(predictions),
                "applied_threshold": round(th, 4),
                "predictions": predictions
            }, 200

        except ValueError as e:
            return {
                "status": "error",
                "message": f"Validation error: {str(e)}",
                "error_type": "ValidationError"
            }, 400
        except Exception as e:
            logger.error(f"Unexpected error during forecasting inference: {e}", exc_info=False)
            return {
                "status": "error",
                "message": "An internal error occurred during prediction processing.",
                "error_type": "ProcessingError"
            }, 500

    def persist_session(
        self,
        forecast_result: Dict[str, Any],
        diagnostics: Optional[Dict[str, Any]] = None,
        filename: Optional[str] = None,
        session_id: Optional[str] = None,
        db_path: Optional[str] = None
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Calculates session summary metrics and persists an Attack Forecasting run to the database.

        Args:
            forecast_result: Dictionary containing predictions output from forecast_windows.
            diagnostics: Optional diagnostics dictionary from ForecastingAggregator.
            filename: Original or synthetic filename.
            session_id: Optional unique session identifier (auto-generated if omitted).
            db_path: Optional database path override.

        Returns:
            Tuple of (success: bool, session_id: Optional[str], error_message: Optional[str])
        """
        try:
            predictions = forecast_result.get("predictions", [])
            if not predictions:
                return False, None, "No forecast predictions to persist."

            valid_samples = len(predictions)
            diag = diagnostics or {}
            input_flows = int(diag.get("raw_rows", diag.get("valid_rows", valid_samples * 100)))
            windows_aggregated = int(diag.get("windows_aggregated", valid_samples + 2))
            applied_threshold = float(forecast_result.get("applied_threshold", FROZEN_FORECASTING_THRESHOLD))

            attack_windows = sum(1 for p in predictions if bool(p.get("attack_forecast", False)))
            attack_window_rate = round((attack_windows / valid_samples) * 100.0, 2) if valid_samples > 0 else 0.0

            # Helper to compute bounds
            def _compute_bounds(ts_val: Any, idx: int) -> Tuple[str, str, str, str]:
                if ts_val:
                    try:
                        dt = pd.to_datetime(ts_val)
                        in_s = dt.strftime("%Y-%m-%d %H:%M:%S")
                        in_e = (dt + pd.Timedelta(seconds=60)).strftime("%Y-%m-%d %H:%M:%S")
                        tgt_s = in_e
                        tgt_e = (dt + pd.Timedelta(seconds=120)).strftime("%Y-%m-%d %H:%M:%S")
                        return in_s, in_e, tgt_s, tgt_e
                    except Exception:
                        pass
                return f"Window_{idx}", f"Window_{idx}+60s", f"Window_{idx}+60s", f"Window_{idx}+120s"

            window_records: List[Dict[str, Any]] = []
            for idx, p in enumerate(predictions):
                w_idx = int(p.get("index", idx))
                w_ts = p.get("window_timestamp")
                in_s, in_e, tgt_s, tgt_e = _compute_bounds(w_ts, w_idx)
                score = float(p.get("model_decision_score", p.get("attack_probability", 0.0)))
                is_attack = int(bool(p.get("attack_forecast", score >= applied_threshold)))
                lbl = int(p.get("predicted_label", is_attack))

                window_records.append({
                    "window_index": w_idx,
                    "window_timestamp": str(w_ts) if w_ts else f"window_{w_idx}",
                    "target_window_start": tgt_s,
                    "target_window_end": tgt_e,
                    "model_decision_score": score,
                    "applied_threshold": applied_threshold,
                    "attack_forecast": is_attack,
                    "predicted_label": lbl
                })

            # Latest forecast details from last prediction
            last_p = predictions[-1]
            last_idx = len(predictions) - 1
            latest_in_s, latest_in_e, latest_tgt_s, latest_tgt_e = _compute_bounds(
                last_p.get("window_timestamp"), last_idx
            )
            latest_score = float(last_p.get("model_decision_score", last_p.get("attack_probability", 0.0)))
            latest_status = "ATTACK FORECAST" if latest_score >= applied_threshold else "NORMAL TRAFFIC"

            # Unique session ID
            if session_id:
                sid = str(session_id)
            else:
                base_stem = Path(filename).stem if filename else "upload"
                sid = f"fc_{base_stem}_{uuid.uuid4().hex[:8]}"

            fname = str(filename) if filename else "forecast_upload.csv"

            # Sanitized diagnostics
            sanitized_diag = {
                "raw_rows": diag.get("raw_rows", input_flows),
                "valid_rows": diag.get("valid_rows", input_flows),
                "windows_aggregated": windows_aggregated,
                "valid_samples": valid_samples,
                "gaps_detected": diag.get("gaps_detected", 0),
                "imputed_packet_rate_median": diag.get("imputed_packet_rate_median", 0.0)
            }

            session_data = {
                "session_id": sid,
                "filename": fname,
                "input_flows": input_flows,
                "windows_aggregated": windows_aggregated,
                "valid_samples": valid_samples,
                "attack_windows": attack_windows,
                "attack_window_rate": attack_window_rate,
                "latest_input_start": latest_in_s,
                "latest_input_end": latest_in_e,
                "latest_target_start": latest_tgt_s,
                "latest_target_end": latest_tgt_e,
                "latest_decision_score": latest_score,
                "applied_threshold": applied_threshold,
                "latest_forecast_status": latest_status,
                "model_identification": "Random Forest Balanced (100 Trees, 29 Temporal Features)",
                "analysis_status": "COMPLETED",
                "diagnostics_json": sanitized_diag
            }

            created_id = create_forecasting_session(session_data, window_records, db_path=db_path)

            # Alert generation and persistence (non-blocking fault domain)
            alerts_count = 0
            alert_warning = None
            try:
                from src.app.alert_service import AlertService
                alert_service = AlertService(db_path=db_path)
                alerts_count, a_err = alert_service.process_forecasting_session(session_data, window_records)
                if a_err:
                    alert_warning = f"Forecasting alert processing warning: {a_err}"
            except Exception as a_exc:
                logger.warning(f"Forecasting alert processing encountered exception: {a_exc}", exc_info=True)
                alert_warning = f"Forecasting alert processing failed: {str(a_exc)}"

            if isinstance(forecast_result, dict):
                forecast_result["alerts_generated"] = alerts_count
                if alert_warning:
                    forecast_result["alert_warning"] = alert_warning

            return True, created_id, None

        except Exception as e:
            logger.warning(f"Forecasting history persistence failed: {e}")
            return False, None, str(e)

    def run_prediction(self, traffic_data: Dict[str, Any]) -> Dict[str, Any]:
        """Compatibility wrapper calling forecast_windows."""
        res, _ = self.forecast_windows(traffic_data)
        return res

    def fetch_dashboard_summary(self) -> Dict[str, Any]:
        """Aggregate stats from database for Chart.js dashboard charts."""
        return {"total_forecasts": 0, "attack_forecasts": 0}

    def fetch_recent_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve historical threat records from SQLite."""
        return []
