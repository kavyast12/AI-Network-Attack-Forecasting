"""
Flask Application Factory.
Initializes Flask app with configured template/static folders, registers blueprints,
configures centralized JSON error handling, and loads the frozen DetectionService and ForecastingService.
"""

import atexit
from typing import Optional, Any
import weakref
from flask import Flask, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge
from src.config import Config, DevelopmentConfig
from src.app.services import DetectionService, ForecastingService
from src.ingestion.live_session import LiveSessionCoordinator


def _stop_weak_coordinator(coord_ref: "weakref.ref[LiveSessionCoordinator]") -> None:
    coord = coord_ref()
    if coord is not None:
        try:
            coord.stop(timeout_sec=2.0)
        except Exception:
            pass


def create_app(
    config_class=Config,
    detection_service: Optional[DetectionService] = None,
    forecasting_service: Optional[ForecastingService] = None,
    live_session_coordinator: Optional[LiveSessionCoordinator] = None,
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

    # 3. Initialize LiveSessionCoordinator once per Flask application instance
    if live_session_coordinator is not None:
        app.live_session_coordinator = live_session_coordinator
    else:
        app.live_session_coordinator = LiveSessionCoordinator(
            detection_service=app.detection_service,
            forecasting_service=app.forecasting_service,
            db_path=app.config.get("DATABASE"),
        )
    atexit.register(_stop_weak_coordinator, weakref.ref(app.live_session_coordinator))

    # 4. Centralized Error Handlers
    _register_error_handlers(app)

    # 5. Register Blueprints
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
