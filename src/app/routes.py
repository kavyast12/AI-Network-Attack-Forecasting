"""
Web and API Route Handlers.
Defines endpoints for dashboard views, manual forecasting inputs,
health checks, and flow attack detection.
"""

from flask import Blueprint, render_template, request, jsonify, current_app
from werkzeug.utils import secure_filename
from typing import Any, Tuple, Optional, Dict, List
import os
import math
import re
import tempfile
import logging
from pathlib import Path

from src.data.forecasting_aggregator import ForecastingAggregator
from src.ingestion.live_capture import (
    InterfaceAccessError,
    InterfaceNotFoundError,
    LiveCaptureError,
    NpcapNotAvailableError,
    UnsupportedLiveLinkTypeError,
)
from src.ingestion.live_session import LiveSessionConflictError
from src.database.db import (
    get_dashboard_telemetry_metrics,
    get_history_summary_metrics,
    get_detection_history,
    get_detection_session_detail,
    delete_detection_session,
    get_forecasting_history,
    get_forecasting_session_detail,
    delete_forecasting_session,
    get_alerts,
    get_unread_alert_counts,
    mark_alert_read,
    mark_all_alerts_read,
    delete_alert,
    get_alert_by_id
)

logger = logging.getLogger(__name__)

main_bp = Blueprint("main", __name__)
api_bp = Blueprint("api", __name__)


# --- Frontend UI Routes ---

@main_bp.route("/")
def dashboard():
    """Render main monitoring and forecasting dashboard."""
    return render_template("index.html")


@main_bp.route("/predict")
def predict_view():
    """Render single/batch traffic inspection form."""
    return render_template("predict.html")


@main_bp.route("/history")
def history_view():
    """Render historic traffic attack logs."""
    return render_template("history.html")


@main_bp.route("/alerts")
def alerts_view():
    """Render system alerts and notifications page."""
    return render_template("alerts.html")


@main_bp.route("/detection")
def detection_view():
    """Render network attack detection page."""
    return render_template("detection.html")


@main_bp.route("/about")
def about_view():
    """Render project architecture, dataset details, and disclaimers."""
    return render_template("about.html")


# --- REST API Endpoints ---

@api_bp.route("/status", methods=["GET"])
def health_status():
    """Legacy API status check."""
    return jsonify({
        "status": "online",
        "service": "AI Network Attack Forecasting Engine",
        "version": "0.1.0"
    })


@api_bp.route("/health", methods=["GET"])
def health():
    """
    Application health and model readiness check.
    Returns operational status, model loaded flags, feature counts, and thresholds
    for both detection and forecasting services.
    Does not expose sensitive filesystem paths.
    """
    det_service = getattr(current_app, "detection_service", None)
    fc_service = getattr(current_app, "forecasting_service", None)

    det_ready = det_service is not None and det_service.is_ready()
    fc_ready = fc_service is not None and fc_service.is_ready()

    # Both models must be ready for overall healthy state
    is_healthy = det_ready and fc_ready

    health_info = {
        "status": "healthy" if is_healthy else "degraded",
        "application": "AI-Based Network Attack Forecasting System",
        # Detection service readiness (preserves backwards compatibility)
        "detection_model_loaded": det_ready,
        "expected_feature_count": len(det_service.predictor.expected_features) if det_ready else 0,
        "supported_class_count": len(det_service.predictor.class_names) if det_ready else 0,
        # Forecasting service readiness
        "forecasting_model_loaded": fc_ready,
        "forecasting_expected_feature_count": len(fc_service.predictor.expected_features) if fc_ready else 0,
        "forecasting_threshold": round(fc_service.predictor.threshold, 4) if fc_ready else None
    }
    status_code = 200 if is_healthy else 503
    return jsonify(health_info), status_code


@api_bp.route("/detect", methods=["POST"])
def detect():
    """
    Network attack flow detection endpoint.
    Accepts single flow dictionary or batch of flow dictionaries.
    Validates structure, executes inference, and returns predictions with probability estimates.
    """
    service = getattr(current_app, "detection_service", None)
    if service is None or not service.is_ready():
        return jsonify({
            "status": "error",
            "message": "Detection model service is currently unavailable.",
            "error_type": "ServiceUnavailable"
        }), 503

    if not request.is_json:
        return jsonify({
            "status": "error",
            "message": "Invalid request format: Content-Type must be application/json.",
            "error_type": "InvalidContentType"
        }), 400

    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({
            "status": "error",
            "message": "Malformed JSON in request body: Unable to parse payload.",
            "error_type": "InvalidJSON"
        }), 400

    result, status_code = service.detect_flows(payload)
    if status_code == 200:
        filename = None
        session_id = None
        notes = None
        if isinstance(payload, dict):
            filename = payload.get("filename")
            session_id = payload.get("session_id")
            notes = payload.get("notes")
        if not filename:
            filename = request.args.get("filename")
        if not session_id:
            session_id = request.args.get("session_id")

        success, sid, err = service.persist_session(
            result_data=result,
            filename=filename,
            session_id=session_id,
            notes=notes
        )
        if success:
            result["session_id"] = sid
            result["history_saved"] = True
        else:
            result["session_id"] = None
            result["history_saved"] = False
            result["persistence_warning"] = "Inference succeeded, but audit history could not be saved to database."
            if err:
                logger.warning(f"Detection persistence warning: {err}")

    return jsonify(result), status_code


@api_bp.route("/metrics", methods=["GET"])
def get_metrics():
    """
    Provide real-time telemetry metrics for Overview Dashboard components.
    Queries the persistent database to provide actual flow counts, attack totals,
    category distribution, lookahead forecasted windows, threat level,
    temporal trend, and recent security events.
    """
    try:
        db_path = current_app.config.get("DATABASE")
        metrics = get_dashboard_telemetry_metrics(db_path=db_path)
        return jsonify(metrics), 200
    except Exception as e:
        logger.error(f"Error fetching dashboard telemetry metrics: {e}", exc_info=True)
        return jsonify({
            "status": "error",
            "message": f"Failed to retrieve dashboard metrics: {str(e)}",
            "error_type": "DatabaseError"
        }), 500


def _parse_save_history_opt_in(req, payload: Any) -> Tuple[bool, Optional[str]]:
    """
    Parses and strictly validates the save_history opt-in flag from query parameters and JSON body.
    Returns (save_history_bool, error_message).
    Rejects ambiguous or non-boolean values (e.g. 'yes', 'maybe', numbers other than 0 or 1).
    """
    # 1. Query parameter validation
    query_raw = req.args.get("save_history")
    parsed_query = None
    if query_raw is not None:
        q_val = str(query_raw).strip().lower()
        if q_val in ("true", "1"):
            parsed_query = True
        elif q_val in ("false", "0"):
            parsed_query = False
        else:
            return False, f"Invalid value for 'save_history' query parameter: '{query_raw}'. Expected 'true', 'false', '1', or '0'."

    # 2. JSON body validation
    body_raw = None
    if isinstance(payload, dict) and "save_history" in payload:
        body_raw = payload["save_history"]

    parsed_body = None
    if body_raw is not None:
        if isinstance(body_raw, bool):
            parsed_body = body_raw
        elif isinstance(body_raw, int) and body_raw in (0, 1):
            parsed_body = bool(body_raw)
        elif isinstance(body_raw, str):
            b_val = body_raw.strip().lower()
            if b_val in ("true", "1"):
                parsed_body = True
            elif b_val in ("false", "0"):
                parsed_body = False
            else:
                return False, f"Invalid value for 'save_history' in JSON body: '{body_raw}'. Expected true, false, 1, or 0."
        else:
            return False, f"Invalid type for 'save_history' in JSON body: '{type(body_raw).__name__}'. Expected boolean."

    # 3. Conflict resolution
    if parsed_query is not None and parsed_body is not None:
        if parsed_query != parsed_body:
            return False, "Conflicting 'save_history' values provided: query parameter and JSON body do not match."
        return parsed_query, None
    elif parsed_query is not None:
        return parsed_query, None
    elif parsed_body is not None:
        return parsed_body, None

    # Default: in-memory inference without persistence
    return False, None


@api_bp.route("/forecast", methods=["POST"])
def forecast_attack():
    """
    1-Minute Network attack forecasting endpoint.
    Accepts single temporal window or batch of temporal windows.
    Validates 29 required numerical features, applies frozen decision threshold (0.12)
    to model decision scores (uncalibrated Random Forest tree-vote fractions),
    and forecasts whether an attack will occur in the next 60-second window (W_(t+1)).
    Inference runs in-memory by default; audit persistence is opt-in via save_history.
    """
    service = getattr(current_app, "forecasting_service", None)
    if service is None or not service.is_ready():
        return jsonify({
            "status": "error",
            "message": "Forecasting model service is currently unavailable.",
            "error_type": "ServiceUnavailable"
        }), 503

    if not request.is_json:
        return jsonify({
            "status": "error",
            "message": "Invalid request format: Content-Type must be application/json.",
            "error_type": "InvalidContentType"
        }), 400

    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({
            "status": "error",
            "message": "Malformed JSON in request body: Unable to parse payload.",
            "error_type": "InvalidJSON"
        }), 400

    # Validate save_history opt-in before executing inference
    save_history, opt_in_err = _parse_save_history_opt_in(request, payload)
    if opt_in_err is not None:
        return jsonify({
            "status": "error",
            "message": f"Validation error: {opt_in_err}",
            "error_type": "ValidationError"
        }), 400

    result, status_code = service.forecast_windows(payload)
    if status_code == 200 and save_history:
        filename = payload.get("filename") if isinstance(payload, dict) else None
        session_id = payload.get("session_id") if isinstance(payload, dict) else None
        if not filename:
            filename = request.args.get("filename")
        if not session_id:
            session_id = request.args.get("session_id")

        success, sid, err = service.persist_session(
            forecast_result=result,
            filename=filename or "api_forecast_batch.json",
            session_id=session_id
        )
        if success:
            result["session_id"] = sid
            result["history_saved"] = True
        else:
            result["session_id"] = None
            result["history_saved"] = False
            result["persistence_warning"] = "Inference succeeded, but audit history could not be saved to database."
            if err:
                logger.warning(f"Forecasting batch persistence warning: {err}")

    return jsonify(result), status_code


@api_bp.route("/forecast/upload", methods=["POST"])
def forecast_upload():
    """
    CSV Upload Endpoint for 1-Minute Network Attack Forecasting.
    Accepts multipart/form-data upload of a network-flow CSV file.
    Aggregates flow records into 60-second temporal windows, constructs the required
    29 lag and delta features, and executes forecasting inference using the frozen model.
    """
    service = getattr(current_app, "forecasting_service", None)
    if service is None or not service.is_ready():
        return jsonify({
            "status": "error",
            "message": "Forecasting model service is currently unavailable.",
            "error_type": "ServiceUnavailable"
        }), 503

    if "file" not in request.files:
        return jsonify({
            "status": "error",
            "message": "No file part in request. A .csv file is required under the 'file' field.",
            "error_type": "ValidationError"
        }), 400

    file = request.files["file"]
    if not file or file.filename == "":
        return jsonify({
            "status": "error",
            "message": "No file selected for upload.",
            "error_type": "ValidationError"
        }), 400

    raw_filename = file.filename or ""
    filename = secure_filename(raw_filename)
    if not filename.lower().endswith(".csv") and not raw_filename.lower().endswith(".csv"):
        return jsonify({
            "status": "error",
            "message": f"Invalid file format: '{raw_filename}'. Only .csv files are supported.",
            "error_type": "ValidationError"
        }), 400

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as tmp:
            tmp_path = tmp.name
            file.save(tmp_path)

        session_id = Path(filename).stem if filename else "uploaded_csv"
        aggregator = ForecastingAggregator(window_size_seconds=60)
        feature_df, diagnostics = aggregator.process_csv(tmp_path, session_id=session_id)

        feature_records = feature_df.to_dict(orient="records")
        forecast_result, status_code = service.forecast_windows(feature_records)

        if status_code != 200:
            return jsonify(forecast_result), status_code

        sample_timestamps = diagnostics.get("sample_timestamps", [])
        raw_predictions = forecast_result.get("predictions", [])
        enriched_predictions = []
        for idx, pred in enumerate(raw_predictions):
            p_copy = dict(pred)
            if idx < len(sample_timestamps):
                p_copy["window_timestamp"] = sample_timestamps[idx]
            enriched_predictions.append(p_copy)

        latest_forecast = enriched_predictions[-1] if enriched_predictions else None

        response_payload = {
            "status": "success",
            "filename": filename or raw_filename,
            "session_id": diagnostics.get("session_id"),
            "applied_threshold": forecast_result.get("applied_threshold", 0.12),
            "diagnostics": diagnostics,
            "latest_forecast": latest_forecast,
            "predictions": enriched_predictions,
            "count": len(enriched_predictions)
        }

        # Persist session to history database
        success, sid, err = service.persist_session(
            forecast_result=response_payload,
            diagnostics=diagnostics,
            filename=filename or raw_filename,
            session_id=diagnostics.get("session_id")
        )
        if success:
            response_payload["session_id"] = sid
            response_payload["history_saved"] = True
        else:
            response_payload["history_saved"] = False
            response_payload["persistence_warning"] = "Inference succeeded, but audit history could not be saved to database."
            if err:
                logger.warning(f"Forecasting upload persistence warning: {err}")

        return jsonify(response_payload), 200

    except ValueError as e:
        return jsonify({
            "status": "error",
            "message": str(e),
            "error_type": "ValidationError"
        }), 400
    except Exception as e:
        logger.error(f"Error processing CSV upload: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "An error occurred while processing the uploaded CSV file.",
            "error_type": "ProcessingError"
        }), 500
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


# =============================================================================
# History & Results Management REST API Endpoints (Phase 7.4.3)
# =============================================================================

@api_bp.route("/history/summary", methods=["GET"])
def get_history_summary():
    """
    Retrieve aggregated lifetime KPIs across both Detection and Forecasting audit histories.
    """
    try:
        summary = get_history_summary_metrics()
        return jsonify({
            "status": "success",
            "summary": summary
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving history summary metrics: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve history summary metrics from database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/history/detection", methods=["GET"])
def list_detection_history():
    """
    Retrieve paginated detection audit logs with optional search and status filtering.
    """
    try:
        try:
            page = int(request.args.get("page", 1))
        except (ValueError, TypeError):
            page = 1
        page = max(1, page)

        try:
            limit = int(request.args.get("limit", request.args.get("page_size", 20)))
        except (ValueError, TypeError):
            limit = 20
        limit = max(1, min(100, limit))

        search = request.args.get("search")
        if search:
            search = search.strip()
            if len(search) > 100:
                search = search[:100]
        else:
            search = None

        status = request.args.get("status", "ALL").strip().upper()
        if status not in ("ALL", "THREATS_ONLY", "CLEAN_ONLY", "COMPLETED", "PARTIAL", "FAILED"):
            status = "ALL"

        data = get_detection_history(page=page, page_size=limit, search=search, status=status)
        return jsonify({
            "status": "success",
            **data
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving detection history: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve detection history from database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/history/detection/<session_id>", methods=["GET"])
def get_detection_session(session_id: str):
    """
    Retrieve complete detail for a single Detection session, including up to 1,000 flagged threat records.
    """
    clean_id = str(session_id).strip()
    if not clean_id or len(clean_id) > 120 or not re.match(r"^[a-zA-Z0-9_\-\.]+$", clean_id):
        return jsonify({
            "status": "error",
            "message": "Invalid session identifier format.",
            "error_type": "ValidationError"
        }), 400

    try:
        detail = get_detection_session_detail(clean_id)
        if detail is None:
            return jsonify({
                "status": "error",
                "message": f"Detection session '{clean_id}' was not found.",
                "error_type": "NotFound"
            }), 404

        return jsonify({
            "status": "success",
            "session": detail
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving detection session detail: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve detection session detail from database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/history/detection/<session_id>", methods=["DELETE"])
def delete_detection_session_endpoint(session_id: str):
    """
    Delete a detection audit session. Cascades to delete all child threat records.
    """
    clean_id = str(session_id).strip()
    if not clean_id or len(clean_id) > 120 or not re.match(r"^[a-zA-Z0-9_\-\.]+$", clean_id):
        return jsonify({
            "status": "error",
            "message": "Invalid session identifier format.",
            "error_type": "ValidationError"
        }), 400

    try:
        deleted = delete_detection_session(clean_id)
        if not deleted:
            return jsonify({
                "status": "error",
                "message": f"Detection session '{clean_id}' was not found.",
                "error_type": "NotFound"
            }), 404

        return jsonify({
            "status": "success",
            "message": f"Detection session '{clean_id}' and all associated threat records were deleted successfully.",
            "session_id": clean_id
        }), 200
    except Exception as e:
        logger.error(f"Error deleting detection session: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to delete detection session from database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/history/forecasting", methods=["GET"])
def list_forecasting_history():
    """
    Retrieve paginated forecasting audit logs with optional search and status filtering.
    """
    try:
        try:
            page = int(request.args.get("page", 1))
        except (ValueError, TypeError):
            page = 1
        page = max(1, page)

        try:
            limit = int(request.args.get("limit", request.args.get("page_size", 20)))
        except (ValueError, TypeError):
            limit = 20
        limit = max(1, min(100, limit))

        search = request.args.get("search")
        if search:
            search = search.strip()
            if len(search) > 100:
                search = search[:100]
        else:
            search = None

        status = request.args.get("status", "ALL").strip().upper()
        if status not in ("ALL", "THREATS_ONLY", "CLEAN_ONLY", "COMPLETED", "PARTIAL", "FAILED"):
            status = "ALL"

        data = get_forecasting_history(page=page, page_size=limit, search=search, status=status)
        return jsonify({
            "status": "success",
            **data
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving forecasting history: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve forecasting history from database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/history/forecasting/<session_id>", methods=["GET"])
def get_forecasting_session(session_id: str):
    """
    Retrieve complete detail for a single Forecasting session, including all 60s window records.
    """
    clean_id = str(session_id).strip()
    if not clean_id or len(clean_id) > 120 or not re.match(r"^[a-zA-Z0-9_\-\.]+$", clean_id):
        return jsonify({
            "status": "error",
            "message": "Invalid session identifier format.",
            "error_type": "ValidationError"
        }), 400

    try:
        detail = get_forecasting_session_detail(clean_id)
        if detail is None:
            return jsonify({
                "status": "error",
                "message": f"Forecasting session '{clean_id}' was not found.",
                "error_type": "NotFound"
            }), 404

        return jsonify({
            "status": "success",
            "session": detail
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving forecasting session detail: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve forecasting session detail from database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/history/forecasting/<session_id>", methods=["DELETE"])
def delete_forecasting_session_endpoint(session_id: str):
    """
    Delete a forecasting audit session. Cascades to delete all child 60s window records.
    """
    clean_id = str(session_id).strip()
    if not clean_id or len(clean_id) > 120 or not re.match(r"^[a-zA-Z0-9_\-\.]+$", clean_id):
        return jsonify({
            "status": "error",
            "message": "Invalid session identifier format.",
            "error_type": "ValidationError"
        }), 400

    try:
        deleted = delete_forecasting_session(clean_id)
        if not deleted:
            return jsonify({
                "status": "error",
                "message": f"Forecasting session '{clean_id}' was not found.",
                "error_type": "NotFound"
            }), 404

        return jsonify({
            "status": "success",
            "message": f"Forecasting session '{clean_id}' and all associated window records were deleted successfully.",
            "session_id": clean_id
        }), 200
    except Exception as e:
        logger.error(f"Error deleting forecasting session: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to delete forecasting session from database.",
            "error_type": "DatabaseError"
        }), 500


# =============================================================================
# Alert System REST API Endpoints (Phase 7.5.2)
# =============================================================================

ALERT_ID_REGEX = re.compile(r"^(alt_(det|fc|sys)_[a-fA-F0-9]{8,16}|legacy_\d+)$")


@api_bp.route("/alerts", methods=["GET"])
def list_alerts():
    """
    Retrieve paginated system alerts with strict filter validation.
    Query parameters:
    - page: Positive integer (default: 1)
    - limit: Integer between 1 and 100 (default: 20)
    - status: ALL, UNREAD_ONLY, READ_ONLY, UNRESOLVED_ONLY (default: ALL)
    - severity: ALL, CRITICAL, WARNING, INFO (default: ALL)
    - subsystem: ALL, DETECTION, FORECASTING, SYSTEM (default: ALL)
    """
    # 1. Validate page
    page_raw = request.args.get("page", 1)
    try:
        page = int(page_raw)
        if page < 1:
            raise ValueError()
    except (ValueError, TypeError):
        return jsonify({
            "status": "error",
            "message": "Validation error: 'page' must be a positive integer.",
            "error_type": "ValidationError"
        }), 400

    # 2. Validate limit
    limit_raw = request.args.get("limit", request.args.get("page_size", 20))
    try:
        limit = int(limit_raw)
        if limit < 1 or limit > 100:
            raise ValueError()
    except (ValueError, TypeError):
        return jsonify({
            "status": "error",
            "message": "Validation error: 'limit' must be an integer between 1 and 100.",
            "error_type": "ValidationError"
        }), 400

    # 3. Validate status
    valid_statuses = ("ALL", "UNREAD_ONLY", "READ_ONLY", "UNRESOLVED_ONLY")
    status = request.args.get("status", "ALL").strip().upper()
    if status not in valid_statuses:
        return jsonify({
            "status": "error",
            "message": f"Validation error: Invalid status filter '{status}'. Must be one of {', '.join(valid_statuses)}.",
            "error_type": "ValidationError"
        }), 400

    # 4. Validate severity
    valid_severities = ("ALL", "CRITICAL", "WARNING", "INFO")
    severity = request.args.get("severity", "ALL").strip().upper()
    if severity not in valid_severities:
        return jsonify({
            "status": "error",
            "message": f"Validation error: Invalid severity filter '{severity}'. Must be one of {', '.join(valid_severities)}.",
            "error_type": "ValidationError"
        }), 400

    # 5. Validate subsystem
    valid_subsystems = ("ALL", "DETECTION", "FORECASTING", "SYSTEM")
    subsystem = request.args.get("subsystem", "ALL").strip().upper()
    if subsystem not in valid_subsystems:
        return jsonify({
            "status": "error",
            "message": f"Validation error: Invalid subsystem filter '{subsystem}'. Must be one of {', '.join(valid_subsystems)}.",
            "error_type": "ValidationError"
        }), 400

    try:
        data = get_alerts(
            page=page,
            page_size=limit,
            status=status,
            severity=severity,
            subsystem=subsystem
        )
        return jsonify({
            "status": "success",
            **data
        }), 200
    except Exception as e:
        logger.error(f"Error listing alerts: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve alerts from database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/alerts/unread-count", methods=["GET"])
def get_unread_alerts_count():
    """
    Retrieve counts of unread alerts across severity levels for navigation badges.
    """
    try:
        counts = get_unread_alert_counts()
        return jsonify({
            "status": "success",
            **counts
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving unread alert counts: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to retrieve unread alert counts from database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/alerts/<alert_id>/read", methods=["PATCH"])
def mark_alert_as_read(alert_id: str):
    """
    Idempotently mark an individual alert as read.
    """
    clean_id = str(alert_id).strip()
    if not clean_id or not ALERT_ID_REGEX.match(clean_id):
        return jsonify({
            "status": "error",
            "message": "Validation error: Invalid alert identifier format.",
            "error_type": "ValidationError"
        }), 400

    try:
        updated = mark_alert_read(clean_id)
        if not updated:
            return jsonify({
                "status": "error",
                "message": f"Alert '{clean_id}' was not found.",
                "error_type": "NotFound"
            }), 404

        return jsonify({
            "status": "success",
            "message": f"Alert '{clean_id}' marked as read.",
            "alert_id": clean_id,
            "is_read": 1
        }), 200
    except Exception as e:
        logger.error(f"Error marking alert read: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to update alert in database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/alerts/mark-all-read", methods=["POST"])
def mark_all_alerts_as_read():
    """
    Idempotently mark all matching unread alerts as read.
    Optional JSON body: {"subsystem": "DETECTION" | "FORECASTING" | "SYSTEM" | "ALL"}
    """
    subsystem = None
    if request.is_json:
        payload = request.get_json(silent=True)
        if isinstance(payload, dict) and "subsystem" in payload:
            sub = str(payload["subsystem"]).strip().upper()
            if sub not in ("ALL", "DETECTION", "FORECASTING", "SYSTEM"):
                return jsonify({
                    "status": "error",
                    "message": f"Validation error: Invalid subsystem '{sub}'. Must be one of ALL, DETECTION, FORECASTING, SYSTEM.",
                    "error_type": "ValidationError"
                }), 400
            if sub != "ALL":
                subsystem = sub

    try:
        updated_count = mark_all_alerts_read(subsystem=subsystem)
        return jsonify({
            "status": "success",
            "message": "All matching alerts marked as read.",
            "updated_count": updated_count
        }), 200
    except Exception as e:
        logger.error(f"Error marking all alerts read: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to update alerts in database.",
            "error_type": "DatabaseError"
        }), 500


@api_bp.route("/alerts/<alert_id>", methods=["DELETE"])
def delete_alert_endpoint(alert_id: str):
    """
    Permanently delete a specific alert by ID.
    """
    clean_id = str(alert_id).strip()
    if not clean_id or not ALERT_ID_REGEX.match(clean_id):
        return jsonify({
            "status": "error",
            "message": "Validation error: Invalid alert identifier format.",
            "error_type": "ValidationError"
        }), 400

    try:
        deleted = delete_alert(clean_id)
        if not deleted:
            return jsonify({
                "status": "error",
                "message": f"Alert '{clean_id}' was not found.",
                "error_type": "NotFound"
            }), 404

        return jsonify({
            "status": "success",
            "message": f"Alert '{clean_id}' deleted successfully.",
            "alert_id": clean_id
        }), 200
    except Exception as e:
        logger.error(f"Error deleting alert: {e}", exc_info=False)
        return jsonify({
            "status": "error",
            "message": "Failed to delete alert from database.",
            "error_type": "DatabaseError"
        }), 500


# =============================================================================
# Live Wi-Fi Monitoring REST API Endpoints (Task 5B-3)
# =============================================================================

@api_bp.route("/live/start", methods=["POST"])
def start_live_capture():
    """
    Start a background live Windows Npcap Wi-Fi packet capture, detection,
    and rolling 60-second forecasting session.
    """
    coordinator = getattr(current_app, "live_session_coordinator", None)
    if coordinator is None:
        return jsonify({
            "status": "error",
            "message": "Live monitoring coordinator is unavailable.",
            "error_type": "ServiceUnavailable",
        }), 503

    payload: Dict[str, Any] = {}
    if request.data and request.data.strip():
        if not request.is_json:
            return jsonify({
                "status": "error",
                "message": "Invalid request format: Content-Type must be application/json.",
                "error_type": "InvalidContentType",
            }), 400
        parsed = request.get_json(silent=True)
        if not isinstance(parsed, dict):
            return jsonify({
                "status": "error",
                "message": "Malformed JSON request body: expected a JSON object.",
                "error_type": "InvalidJSON",
            }), 400
        payload = parsed

    interface = payload.get("interface", None)
    promiscuous = payload.get("promiscuous", False)
    bpf_filter = payload.get("bpf_filter", None)
    persist_history = payload.get("persist_history", True)
    empty_window_policy = payload.get("empty_window_policy", "break_on_empty")

    if interface is not None and (not isinstance(interface, str) or not interface.strip()):
        return jsonify({
            "status": "error",
            "message": "Validation error: 'interface' must be a non-empty string when provided.",
            "error_type": "ValidationError",
        }), 400
    if not isinstance(promiscuous, bool):
        return jsonify({
            "status": "error",
            "message": "Validation error: 'promiscuous' must be a boolean.",
            "error_type": "ValidationError",
        }), 400
    if bpf_filter is not None and not isinstance(bpf_filter, str):
        return jsonify({
            "status": "error",
            "message": "Validation error: 'bpf_filter' must be a string or null.",
            "error_type": "ValidationError",
        }), 400
    if not isinstance(persist_history, bool):
        return jsonify({
            "status": "error",
            "message": "Validation error: 'persist_history' must be a boolean.",
            "error_type": "ValidationError",
        }), 400

    try:
        snapshot = coordinator.start(
            interface=interface,
            promiscuous=promiscuous,
            bpf_filter=bpf_filter,
            persist_history=persist_history,
            empty_window_policy=empty_window_policy,
        )
        return jsonify(snapshot), 200
    except LiveSessionConflictError as exc:
        return jsonify({
            "status": "error",
            "message": str(exc),
            "error_type": "SessionAlreadyRunning",
        }), 409
    except ValueError as exc:
        return jsonify({
            "status": "error",
            "message": f"Validation error: {exc}",
            "error_type": "ValidationError",
        }), 400
    except InterfaceNotFoundError as exc:
        return jsonify({
            "status": "error",
            "message": str(exc),
            "error_type": "InterfaceNotFound",
        }), 404
    except InterfaceAccessError as exc:
        return jsonify({
            "status": "error",
            "message": str(exc),
            "error_type": "InterfaceAccessDenied",
        }), 403
    except NpcapNotAvailableError as exc:
        return jsonify({
            "status": "error",
            "message": str(exc),
            "error_type": "NpcapUnavailable",
        }), 503
    except UnsupportedLiveLinkTypeError as exc:
        return jsonify({
            "status": "error",
            "message": str(exc),
            "error_type": "UnsupportedLinkType",
        }), 400
    except LiveCaptureError as exc:
        logger.error("Live capture start error: %s", exc, exc_info=False)
        return jsonify({
            "status": "error",
            "message": str(exc),
            "error_type": "LiveCaptureError",
        }), 500
    except Exception:
        logger.error("Unexpected error starting live capture session", exc_info=True)
        return jsonify({
            "status": "error",
            "message": "Failed to start live capture session.",
            "error_type": "InternalServerError",
        }), 500


@api_bp.route("/live/stop", methods=["POST"])
def stop_live_capture():
    """
    Gracefully stop an active live monitoring session, flush pending flows,
    finalize session persistence, and return the final status snapshot.
    """
    coordinator = getattr(current_app, "live_session_coordinator", None)
    if coordinator is None:
        return jsonify({
            "status": "error",
            "message": "Live monitoring coordinator is unavailable.",
            "error_type": "ServiceUnavailable",
        }), 503

    timeout_sec = 5.0
    if request.data and request.data.strip():
        if not request.is_json:
            return jsonify({
                "status": "error",
                "message": "Invalid request format: Content-Type must be application/json.",
                "error_type": "InvalidContentType",
            }), 400
        parsed = request.get_json(silent=True)
        if not isinstance(parsed, dict):
            return jsonify({
                "status": "error",
                "message": "Malformed JSON request body: expected a JSON object.",
                "error_type": "InvalidJSON",
            }), 400
        if "timeout_sec" in parsed:
            raw_t = parsed["timeout_sec"]
            if (
                isinstance(raw_t, bool)
                or not isinstance(raw_t, (int, float))
                or not math.isfinite(raw_t)
                or raw_t <= 0
                or raw_t > 30
            ):
                return jsonify({
                    "status": "error",
                    "message": "Validation error: 'timeout_sec' must be a finite number in (0, 30].",
                    "error_type": "ValidationError",
                }), 400
            timeout_sec = float(raw_t)

    snapshot = coordinator.stop(timeout_sec=timeout_sec)
    return jsonify(snapshot), 200


@api_bp.route("/live/status", methods=["GET"])
def get_live_capture_status():
    """Return the current sanitized in-memory snapshot for the live monitoring coordinator."""
    coordinator = getattr(current_app, "live_session_coordinator", None)
    if coordinator is None:
        return jsonify({
            "status": "error",
            "message": "Live monitoring coordinator is unavailable.",
            "error_type": "ServiceUnavailable",
        }), 503

    return jsonify(coordinator.get_status()), 200


