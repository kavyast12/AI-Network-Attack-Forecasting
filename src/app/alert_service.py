"""
Alert and Notification Service Layer (Phase 7.5.2).

Coordinates real-time alert generation, severity assessment, episode consolidation,
session-anchored SHA-256 deduplication, and persistence for both Flow Attack Detection
and 1-Minute Temporal Lookahead Forecasting subsystems.

Architectural Guiding Principles:
1. Strict Semantic Distinction: Observed retrospective attack detections are never conflated
   with predicted prospective future forecasts.
2. Scientific Candor: Model outputs are uncalibrated Random Forest tree-vote fractions
   (1/N sum I(Tree_i(x)=1)), not calibrated probabilities. Frozen decision boundary theta = 0.12.
3. Operational Triage Heuristics (P-OTH): Critical thresholds (e.g., 0.35, 5 flows, 5% rate)
   are explicit operational triage policies, not intrinsic model limits.
4. Anti-Flooding by Design: Clean sessions and negative forecasts are suppressed by default.
   Consecutive positive forecast windows are grouped into consolidated episodes.
5. Collision-Proof Deduplication: Deterministic fingerprints prevent duplicate alerts upon replay
   without cross-session interference.
6. Zero Raw Data Retention: No raw IP addresses, MAC addresses, or packet payloads stored.
"""

import hashlib
import json
import logging
import uuid
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timedelta

from src.database.db import (
    create_system_alerts_batch,
    FROZEN_FORECASTING_THRESHOLD
)

logger = logging.getLogger(__name__)

# Default policy configuration
DEFAULT_ENABLE_INFO_ALERTS = False

# Operational Triage Heuristics (Policy-Defined, not model boundaries)
HEURISTIC_CRITICAL_FORECAST_SCORE = 0.35
HEURISTIC_CRITICAL_BURST_FLOWS = 5
HEURISTIC_CRITICAL_BURST_RATE = 5.0
CRITICAL_ATTACK_CATEGORIES = {"DDoS", "Bot", "Infiltration"}


def _compute_sha256(payload_str: str) -> str:
    """Computes SHA-256 hex digest for deduplication fingerprinting."""
    return hashlib.sha256(payload_str.encode("utf-8")).hexdigest()


class AlertService:
    """
    Service managing alert generation and persistence for Detection and Forecasting.
    Decoupled and non-blocking relative to primary model inference.
    """

    def __init__(self, enable_info_alerts: bool = DEFAULT_ENABLE_INFO_ALERTS, db_path: Optional[str] = None):
        self.enable_info_alerts = enable_info_alerts
        self.db_path = db_path

    # =========================================================================
    # Detection Subsystem Alert Generator
    # =========================================================================

    def generate_detection_alerts(
        self,
        session_data: Dict[str, Any],
        threat_records: Optional[List[Dict[str, Any]]] = None
    ) -> List[Dict[str, Any]]:
        """
        Evaluates detection session metrics and flagged threat records to generate
        retrospective attack alerts.

        Rules:
        - Clean session (malicious_count == 0): Suppressed by default (INFO if enabled).
        - Multi-flow attack burst (malicious_count >= 5 OR attack_rate > 5.0% OR critical category):
          Emits CRITICAL alert.
        - Isolated malicious flows (1 to 4 flows of non-critical category):
          Emits WARNING alert.
        """
        sid = str(session_data.get("session_id", "unknown_session"))
        total_flows = int(session_data.get("total_flows", 0))
        malicious_count = int(session_data.get("malicious_count", 0))
        attack_rate = float(session_data.get("attack_rate", 0.0))
        top_attack_type = str(session_data.get("top_attack_type", "NONE"))
        class_dist = session_data.get("class_distribution", {})

        alerts: List[Dict[str, Any]] = []

        # 1. Clean session
        if malicious_count == 0:
            if self.enable_info_alerts:
                fp = _compute_sha256(f"DET_CLEAN:{sid}:{total_flows}")
                alerts.append({
                    "alert_id": f"alt_det_{uuid.uuid4().hex[:12]}",
                    "source_subsystem": "DETECTION",
                    "alert_type": "DETECTION_CLEAN_SESSION",
                    "severity": "INFO",
                    "title": "Clean Inspection Run: No Threats Detected",
                    "description": f"Retrospective flow inspection for session {sid} evaluated {total_flows} flows with 100% benign classification.",
                    "attack_type": "BENIGN",
                    "session_id": sid,
                    "model_decision_score": None,
                    "threshold": None,
                    "dedup_fingerprint": fp
                })
            return alerts

        # 2. Check for critical burst or high-consequence category
        is_critical_burst = (
            malicious_count >= HEURISTIC_CRITICAL_BURST_FLOWS or
            attack_rate > HEURISTIC_CRITICAL_BURST_RATE or
            top_attack_type in CRITICAL_ATTACK_CATEGORIES
        )

        if is_critical_burst:
            # Format distribution summary without raw network data
            dist_summary = ", ".join([f"{k}: {v}" for k, v in class_dist.items() if k != "BENIGN"]) if isinstance(class_dist, dict) else top_attack_type
            fp = _compute_sha256(f"DET_BURST:{sid}:{top_attack_type}:{malicious_count}")
            alerts.append({
                "alert_id": f"alt_det_{uuid.uuid4().hex[:12]}",
                "source_subsystem": "DETECTION",
                "alert_type": "DETECTION_BURST_ATTACK",
                "severity": "CRITICAL",
                "title": f"Security Alert: Multi-Flow Attack Burst ({malicious_count} Threats)",
                "description": (
                    f"Retrospective detection session {sid} identified {malicious_count} malicious flow(s) "
                    f"out of {total_flows} ({attack_rate:.2f}% attack rate). "
                    f"Primary observed threat: {top_attack_type}. Distribution: [{dist_summary}]."
                ),
                "attack_type": top_attack_type,
                "session_id": sid,
                "model_decision_score": None,
                "threshold": None,
                "dedup_fingerprint": fp
            })
        else:
            # Isolated threat flows (1-4 flows of non-critical category, e.g. PortScan, Web Attack)
            fp = _compute_sha256(f"DET_FLOW:{sid}:{top_attack_type}:{malicious_count}")
            alerts.append({
                "alert_id": f"alt_det_{uuid.uuid4().hex[:12]}",
                "source_subsystem": "DETECTION",
                "alert_type": "DETECTION_FLOW_THREAT",
                "severity": "WARNING",
                "title": f"Malicious Flow Detected: {top_attack_type} ({malicious_count} Threats)",
                "description": (
                    f"Retrospective detection session {sid} identified {malicious_count} isolated malicious flow(s) "
                    f"out of {total_flows} ({attack_rate:.2f}% attack rate). "
                    f"Primary observed threat signature: {top_attack_type}."
                ),
                "attack_type": top_attack_type,
                "session_id": sid,
                "model_decision_score": None,
                "threshold": None,
                "dedup_fingerprint": fp
            })

        return alerts

    # =========================================================================
    # Forecasting Subsystem Alert Generator
    # =========================================================================

    def generate_forecasting_alerts(
        self,
        session_data: Dict[str, Any],
        window_records: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Evaluates temporal window forecast records and groups positive windows
        into either isolated WARNING alerts or consolidated CRITICAL episodes.

        Rules:
        - Negative forecast windows (score < 0.12): Suppressed by default (no alert).
        - Single isolated positive window: Emits ONE WARNING alert (FORECAST_SINGLE_WINDOW).
        - Two or more adjacent continuous positive windows: Consolidated into ONE CRITICAL alert
          (FORECAST_SUSTAINED_EPISODE).
        - Genuinely consecutive requirement: Adjacent index + exact 60-second temporal continuity.
          Gaps or sub-threshold windows break the episode immediately.
        - Zero duplicate alerts: Constituent windows in an episode DO NOT emit single alerts.
        """
        sid = str(session_data.get("session_id", "unknown_session"))
        threshold = float(session_data.get("applied_threshold", FROZEN_FORECASTING_THRESHOLD))

        if not window_records:
            return []

        # Filter windows with scores >= threshold
        # Sort by window_index to guarantee chronological sequence
        sorted_records = sorted(window_records, key=lambda w: int(w.get("window_index", 0)))

        # Identify positive windows
        positive_indices = set()
        for idx, w in enumerate(sorted_records):
            score = float(w.get("model_decision_score", w.get("attack_probability", 0.0)))
            if score >= threshold:
                positive_indices.add(idx)

        # If zero positive windows
        if not positive_indices:
            if self.enable_info_alerts:
                fp = _compute_sha256(f"FC_NORMAL:{sid}:{len(sorted_records)}")
                return [{
                    "alert_id": f"alt_fc_{uuid.uuid4().hex[:12]}",
                    "source_subsystem": "FORECASTING",
                    "alert_type": "FORECAST_NORMAL_TRAFFIC",
                    "severity": "INFO",
                    "title": "Baseline Traffic Horizon: No Attack Forecast",
                    "description": f"All {len(sorted_records)} 60-second temporal windows in session {sid} evaluated below decision threshold θ = {threshold}.",
                    "attack_type": "BENIGN",
                    "session_id": sid,
                    "model_decision_score": None,
                    "threshold": threshold,
                    "dedup_fingerprint": fp
                }]
            return []

        # Helper function to check if two adjacent records have exact 60s continuity
        def _is_continuous(r1: Dict[str, Any], r2: Dict[str, Any]) -> bool:
            w_idx1 = int(r1.get("window_index", -1))
            w_idx2 = int(r2.get("window_index", -1))
            if w_idx2 != w_idx1 + 1:
                return False

            # Check timestamp delta if valid parseable timestamps exist
            ts1_raw = r1.get("window_timestamp")
            ts2_raw = r2.get("window_timestamp")
            if ts1_raw and ts2_raw:
                try:
                    dt1 = datetime.fromisoformat(str(ts1_raw).replace("Z", "").replace(" ", "T"))
                    dt2 = datetime.fromisoformat(str(ts2_raw).replace("Z", "").replace(" ", "T"))
                    diff_seconds = abs((dt2 - dt1).total_seconds())
                    # Exact 60s interval with small aggregation tolerance (+/- 5s)
                    if diff_seconds < 55 or diff_seconds > 65:
                        return False
                except Exception:
                    # If non-iso string, rely on index continuity
                    pass

            return True

        # Group positive records into contiguous episode blocks
        episodes: List[List[Dict[str, Any]]] = []
        current_block: List[Dict[str, Any]] = []

        for idx, record in enumerate(sorted_records):
            score = float(record.get("model_decision_score", record.get("attack_probability", 0.0)))
            if score >= threshold:
                if not current_block:
                    current_block.append(record)
                else:
                    # Check if continuous with previous record in current_block
                    prev_record = current_block[-1]
                    if _is_continuous(prev_record, record):
                        current_block.append(record)
                    else:
                        # Continuity broken (gap or missing window) -> flush current_block and start new
                        episodes.append(current_block)
                        current_block = [record]
            else:
                # Sub-threshold window -> breaks any current episode
                if current_block:
                    episodes.append(current_block)
                    current_block = []

        if current_block:
            episodes.append(current_block)

        alerts: List[Dict[str, Any]] = []

        # Generate alerts from episodes
        for block in episodes:
            if not block:
                continue

            if len(block) == 1:
                # 1. Single Isolated Positive Window (WARNING alert)
                w = block[0]
                w_idx = int(w.get("window_index", 0))
                w_score = float(w.get("model_decision_score", w.get("attack_probability", 0.0)))
                tgt_start = str(w.get("target_window_start", f"Window_{w_idx}+60s"))
                tgt_end = str(w.get("target_window_end", f"Window_{w_idx}+120s"))

                # Severity: WARNING for isolated positive forecast; elevated to CRITICAL only if peak score >= 0.35 (P-OTH)
                sev = "CRITICAL" if w_score >= HEURISTIC_CRITICAL_FORECAST_SCORE else "WARNING"
                fp = _compute_sha256(f"FC_WIN:{sid}:{w_idx}:{tgt_start}")

                alerts.append({
                    "alert_id": f"alt_fc_{uuid.uuid4().hex[:12]}",
                    "source_subsystem": "FORECASTING",
                    "alert_type": "FORECAST_SINGLE_WINDOW",
                    "severity": sev,
                    "title": f"Attack Forecast Warning: Lookahead Window W(t+1) Alert",
                    "description": (
                        f"Statistical model forecasts elevated attack likelihood for upcoming lookahead 60-second window "
                        f"({tgt_start} to {tgt_end}). Model decision score: {w_score * 100:.2f}% (Decision threshold θ = {threshold}). "
                        f"Forecast indicates potential impending attack activity; not an observed past event."
                    ),
                    "attack_type": "FORECAST_ATTACK",
                    "session_id": sid,
                    "model_decision_score": round(w_score, 4),
                    "threshold": threshold,
                    "dedup_fingerprint": fp
                })

            else:
                # 2. Consolidated Sustained Episode (>= 2 adjacent windows) -> ONE CRITICAL alert
                start_w = block[0]
                end_w = block[-1]
                start_idx = int(start_w.get("window_index", 0))
                end_idx = int(end_w.get("window_index", 0))
                window_count = len(block)

                scores = [float(w.get("model_decision_score", w.get("attack_probability", 0.0))) for w in block]
                peak_score = max(scores)
                tgt_start = str(start_w.get("target_window_start", f"Window_{start_idx}+60s"))
                tgt_end = str(end_w.get("target_window_end", f"Window_{end_idx}+120s"))

                fp = _compute_sha256(f"FC_EPISODE:{sid}:{start_idx}:{end_idx}:{window_count}")

                alerts.append({
                    "alert_id": f"alt_fc_{uuid.uuid4().hex[:12]}",
                    "source_subsystem": "FORECASTING",
                    "alert_type": "FORECAST_SUSTAINED_EPISODE",
                    "severity": "CRITICAL",
                    "title": f"Critical Alert: Sustained Multi-Window Attack Forecast ({window_count} Windows)",
                    "description": (
                        f"Continuous temporal sequence assessment in session {sid} forecasts persistent malicious traffic "
                        f"across {window_count} consecutive 60-second windows (Lookahead horizon: {tgt_start} to {tgt_end}, "
                        f"total span {window_count * 60}s). Peak model decision score: {peak_score * 100:.2f}% "
                        f"(Decision threshold θ = {threshold}). Constituent windows consolidated into single episode."
                    ),
                    "attack_type": "FORECAST_ATTACK",
                    "session_id": sid,
                    "model_decision_score": round(peak_score, 4),
                    "threshold": threshold,
                    "dedup_fingerprint": fp
                })

        return alerts

    # =========================================================================
    # Persistence & Orchestration Methods
    # =========================================================================

    def process_detection_session(
        self,
        session_data: Dict[str, Any],
        threat_records: Optional[List[Dict[str, Any]]] = None
    ) -> Tuple[int, Optional[str]]:
        """
        Generates and persists detection alerts in a non-blocking fault domain.
        Returns (alerts_created_count, error_message).
        """
        try:
            alerts = self.generate_detection_alerts(session_data, threat_records)
            if not alerts:
                return 0, None
            inserted = create_system_alerts_batch(alerts, db_path=self.db_path)
            logger.info(f"Detection alert processing complete: {inserted} new alert(s) persisted for session '{session_data.get('session_id')}'.")
            return inserted, None
        except Exception as e:
            logger.warning(f"Detection alert processing failed (non-blocking): {e}", exc_info=True)
            return 0, str(e)

    def process_forecasting_session(
        self,
        session_data: Dict[str, Any],
        window_records: List[Dict[str, Any]]
    ) -> Tuple[int, Optional[str]]:
        """
        Generates and persists forecasting alerts in a non-blocking fault domain.
        Returns (alerts_created_count, error_message).
        """
        try:
            alerts = self.generate_forecasting_alerts(session_data, window_records)
            if not alerts:
                return 0, None
            inserted = create_system_alerts_batch(alerts, db_path=self.db_path)
            logger.info(f"Forecasting alert processing complete: {inserted} new alert(s) persisted for session '{session_data.get('session_id')}'.")
            return inserted, None
        except Exception as e:
            logger.warning(f"Forecasting alert processing failed (non-blocking): {e}", exc_info=True)
            return 0, str(e)
