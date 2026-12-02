"""
Flask Application Factory.
Initializes Flask app with configured template/static folders, registers blueprints,
configures centralized JSON error handling, and loads the frozen DetectionService and ForecastingService.
"""

from datetime import datetime, timezone
import threading
from typing import Optional, Any, Dict
from flask import Flask, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge
from src.config import Config, DevelopmentConfig
from src.app.services import DetectionService, ForecastingService


class CurrentProcessTelemetry:
    """
    Thread-safe in-memory activity counters scoped strictly to the current Flask app instance/process.
    Initialized to zero on app startup and resets on process restart.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        self._detection_runs = 0
        self._detection_flows_analyzed = 0
        self._detection_attacks_detected = 0
        self._forecasting_runs = 0
        self._forecasting_windows_evaluated = 0
        self._forecasting_attack_windows = 0

    def record_detection_success(self, flows_count: int, attacks_count: int) -> None:
        """Record a completed detection inference call."""
        with self._lock:
            self._detection_runs += 1
            self._detection_flows_analyzed += max(0, int(flows_count))
            self._detection_attacks_detected += max(0, int(attacks_count))

    def record_forecasting_success(self, windows_count: int, attack_windows_count: int) -> None:
        """Record a completed forecasting inference call."""
        with self._lock:
            self._forecasting_runs += 1
            self._forecasting_windows_evaluated += max(0, int(windows_count))
            self._forecasting_attack_windows += max(0, int(attack_windows_count))

    def snapshot(self) -> Dict[str, Any]:
        """Return a consistent read-only snapshot of current-process counters."""
        with self._lock:
            return {
                "started_at": self._started_at,
                "persists_across_restarts": False,
                "detection_runs": self._detection_runs,
                "detection_flows_analyzed": self._detection_flows_analyzed,
                "detection_attacks_detected": self._detection_attacks_detected,
                "forecasting_runs": self._forecasting_runs,
                "forecasting_windows_evaluated": self._forecasting_windows_evaluated,
                "forecasting_attack_windows": self._forecasting_attack_windows,
            }


def create_app(
    config_class=Config,
    detection_service: Optional[DetectionService] = None,
    forecasting_service: Optional[ForecastingService] = None
) -> Flask:
    """
    Create and configure an instance of the Flask application.

    Args:
        config_class: Configuration class containing settings and model paths.
        detection_service: Optional pre-configured DetectionService (e.g. for testing/mocking).
        forecasting_service: Optional pre-configured ForecastingService (e.g. for testing/mocking).

    Returns:
        Configured Flask application instance.
    """
    app = Flask(
        __name__,
        template_folder=getattr(config_class, "TEMPLATES_FOLDER", None),
        static_folder=getattr(config_class, "STATIC_FOLDER", None)
    )
    app.config.from_object(config_class)

    # 0. Initialize thread-safe in-memory current-process activity counters (zero on boot)
    app.process_telemetry = CurrentProcessTelemetry()

    # 1. Initialize DetectionService once at startup
    if detection_service is not None:
        app.detection_service = detection_service
    else:
        # Avoid loading large models when testing unless explicitly requested or not in test mode
        if not app.config.get("TESTING", False):
            app.detection_service = DetectionService(config=config_class)
        else:
            app.detection_service = DetectionService(config=None)

    # 2. Initialize ForecastingService once at startup
    if forecasting_service is not None:
        app.forecasting_service = forecasting_service
    else:
        if not app.config.get("TESTING", False):
            app.forecasting_service = ForecastingService(config=config_class)
        else:
            app.forecasting_service = ForecastingService(config=None)

    # 3. Centralized Error Handlers
    _register_error_handlers(app)

    # 4. Register Blueprints
    from src.app.routes import main_bp, api_bp
    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    return app


def _register_error_handlers(app: Flask):
    """Registers centralized JSON error handlers to prevent exposing internal stack traces."""

    @app.errorhandler(400)
    def bad_request_error(e):
        return jsonify({
            "status": "error",
            "message": getattr(e, "description", "Bad Request"),
            "error_type": "BadRequest"
        }), 400

    @app.errorhandler(404)
    def not_found_error(e):
        return jsonify({
            "status": "error",
            "message": "The requested resource was not found on this server.",
            "error_type": "NotFound"
        }), 404

    @app.errorhandler(405)
    def method_not_allowed_error(e):
        return jsonify({
            "status": "error",
            "message": f"Method {request.method} is not allowed for the requested URL.",
            "error_type": "MethodNotAllowed"
        }), 405

    @app.errorhandler(413)
    @app.errorhandler(RequestEntityTooLarge)
    def request_entity_too_large(e):
        return jsonify({
            "status": "error",
            "message": "Uploaded file exceeds the maximum allowed size (128 MiB).",
            "error_type": "PayloadTooLarge"
        }), 413

    @app.errorhandler(500)
    def internal_server_error(e):
        return jsonify({
            "status": "error",
            "message": "An unexpected internal server error occurred.",
            "error_type": "InternalServerError"
        }), 500
