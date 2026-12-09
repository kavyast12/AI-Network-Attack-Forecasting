"""
Live Monitoring Session Coordinator (Task 5B-3).

Orchestrates real-time Windows Npcap Wi-Fi packet capture, packet-level feature
extraction, stateful bidirectional flow assembly with clock-driven expiration,
70-feature multi-class attack detection, and 29-feature 1-minute rolling window
forecasting inside bounded background worker threads.

Safety & Privacy Guarantees:
- Bounded `ParsedPacket` queue between capture and analysis workers (never retains raw bytes)
- Strict concurrency protection (`RLock` + `Event`) preventing duplicate starts or zombie threads
- Data-loss awareness: queue overflows or capture failures immediately reset forecasting
  lag continuity (`gap_reset`) rather than producing misleading forecasts
- Zero raw IP addresses or payload bytes exposed in API snapshots or persisted records
- Non-blocking persistence & alert generation via existing `DetectionService`,
  `ForecastingService`, and `AlertService` contracts
"""

from collections import deque
import logging
import queue
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple
import uuid

from src.app.services import DetectionService, ForecastingService
from src.database.db import MAX_DETECTION_DETAIL_RECORDS, FROZEN_FORECASTING_THRESHOLD
from src.ingestion.flow_assembler import AssembledFlow, FlowAssembler
from src.ingestion.live_capture import (
    LiveCaptureBackend,
    LiveCaptureDiagnostics,
    LiveCaptureError,
    NpcapLiveReader,
)
from src.ingestion.live_window_aggregator import (
    LiveWindowAggregator,
    VALID_EMPTY_WINDOW_POLICIES,
    WindowEvaluationResult,
)
from src.ingestion.packet_feature_extractor import PacketFeatureExtractor
from src.ingestion.pcap_parser import ParsedPacket


logger = logging.getLogger(__name__)


class LiveSessionError(RuntimeError):
    """Base error for live monitoring coordinator operations."""
    pass


class LiveSessionConflictError(LiveSessionError):
    """Raised when attempting to start a live session while one is already active."""
    pass


SESSION_STATE_IDLE = "idle"
SESSION_STATE_RUNNING = "running"
SESSION_STATE_STOPPING = "stopping"
SESSION_STATE_STOPPED = "stopped"
SESSION_STATE_ERROR = "error"

FORECAST_STATE_WARMING_UP = "warming_up"
FORECAST_STATE_ACTIVE = "active"
FORECAST_STATE_GAP_RESET = "gap_reset"
FORECAST_STATE_UNAVAILABLE = "unavailable"


def _sanitize_flow_prediction(flow: AssembledFlow, pred: Dict[str, Any]) -> Dict[str, Any]:
    """Builds a sanitized, IP-free, payload-free flow detection record for live telemetry."""
    meta = flow.metadata
    return {
        "predicted_label": str(pred.get("predicted_label", "BENIGN")),
        "predicted_class_index": int(pred.get("predicted_class_index", 0)),
        "is_attack": bool(pred.get("is_attack", False)),
        "confidence": float(pred.get("confidence", 0.0)),
        "protocol": int(meta.get("protocol", 0)),
        "dst_port": int(meta.get("dst_port", 0)),
        "packet_count": int(meta.get("packet_count", 0)),
        "termination_reason": str(meta.get("termination_reason", "unknown")),
        "start_ts": float(meta.get("start_ts", 0.0)),
        "end_ts": float(meta.get("end_ts", 0.0)),
    }


def _compute_next_window_bounds(window_timestamp: str) -> Tuple[str, str]:
    """Computes human-readable target lookahead window bounds W_(t+1)."""
    import pandas as pd  # Local import aligned with ForecastingService

    try:
        dt = pd.to_datetime(window_timestamp)
        tgt_start = (dt + pd.Timedelta(seconds=60)).strftime("%Y-%m-%d %H:%M:%S")
        tgt_end = (dt + pd.Timedelta(seconds=120)).strftime("%Y-%m-%d %H:%M:%S")
        return tgt_start, tgt_end
    except Exception:
        return f"{window_timestamp}+60s", f"{window_timestamp}+120s"


class LiveSessionCoordinator:
    """
    Thread-safe background session coordinator connecting Npcap live capture
    to `PacketFeatureExtractor`, `FlowAssembler`, `LiveWindowAggregator`,
    `DetectionService`, `ForecastingService`, and SQLite/Alert persistence.
    """

    def __init__(
        self,
        detection_service: Optional[DetectionService] = None,
        forecasting_service: Optional[ForecastingService] = None,
        *,
        db_path: Optional[str] = None,
        backend_factory: Optional[Callable[[], LiveCaptureBackend]] = None,
        reader_factory: Optional[Callable[..., NpcapLiveReader]] = None,
        clock_fn: Callable[[], float] = time.time,
        max_queue_size: int = 4096,
        detection_batch_size: int = 16,
        detection_flush_interval_sec: float = 2.0,
        poll_interval_sec: float = 0.25,
        sweep_interval_sec: float = 1.0,
        flow_idle_timeout_sec: float = 120.0,
        flow_active_timeout_sec: float = 600.0,
        window_size_seconds: int = 60,
        recent_results_limit: int = 25,
    ):
        if max_queue_size < 1:
            raise ValueError("max_queue_size must be at least 1.")
        if detection_batch_size < 1:
            raise ValueError("detection_batch_size must be at least 1.")
        if poll_interval_sec <= 0:
            raise ValueError("poll_interval_sec must be positive.")
        if sweep_interval_sec <= 0:
            raise ValueError("sweep_interval_sec must be positive.")

        self._detection_service = detection_service
        self._forecasting_service = forecasting_service
        self._db_path = db_path
        self._backend_factory = backend_factory
        self._reader_factory = reader_factory
        self._clock_fn = clock_fn

        self._max_queue_size = int(max_queue_size)
        self._detection_batch_size = int(detection_batch_size)
        self._detection_flush_interval_sec = float(detection_flush_interval_sec)
        self._poll_interval_sec = float(poll_interval_sec)
        self._sweep_interval_sec = float(sweep_interval_sec)
        self._flow_idle_timeout_sec = float(flow_idle_timeout_sec)
        self._flow_active_timeout_sec = float(flow_active_timeout_sec)
        self._window_size_seconds = int(window_size_seconds)
        self._recent_results_limit = max(1, int(recent_results_limit))

        self._state_lock = threading.RLock()
        self._stop_event: Optional[threading.Event] = None
        self._reader: Optional[NpcapLiveReader] = None
        self._capture_thread: Optional[threading.Thread] = None
        self._analysis_thread: Optional[threading.Thread] = None
        self._packet_queue: Optional[queue.Queue[Optional[ParsedPacket]]] = None

        self._reset_session_telemetry(initial=True)

    def _reset_session_telemetry(self, *, initial: bool = False) -> None:
        self._session_id: Optional[str] = None
        self._session_state: str = SESSION_STATE_IDLE if initial else SESSION_STATE_STOPPED
        self._started_at_wall: Optional[float] = None
        self._stopped_at_wall: Optional[float] = None
        self._last_error: Optional[str] = None
        self._persist_history: bool = True

        self._interface_meta: Dict[str, Any] = {}
        self._capture_diagnostics: Optional[LiveCaptureDiagnostics] = None

        self._packets_captured: int = 0
        self._packets_processed: int = 0
        self._packets_dropped_queue: int = 0
        self._queue_overflowed: bool = False
        self._capture_failed: bool = False
        self._data_loss_event = threading.Event()

        self._flows_completed: int = 0
        self._flows_scored: int = 0
        self._attacks_detected: int = 0
        self._benign_flows: int = 0
        self._class_distribution: Dict[str, int] = {}
        self._detection_batches_scored: int = 0
        self._latest_detection_results: Deque[Dict[str, Any]] = deque(maxlen=self._recent_results_limit)
        self._latest_threat_results: Deque[Dict[str, Any]] = deque(maxlen=self._recent_results_limit)

        fc_ready = self._is_forecasting_ready()
        self._forecasting_state: str = FORECAST_STATE_WARMING_UP if fc_ready else FORECAST_STATE_UNAVAILABLE
        self._forecasting_reason: str = (
            "Waiting to collect 3 consecutive 60-second windows before forecasting."
            if fc_ready
            else "Forecasting model service is unavailable."
        )
        self._latest_forecast: Optional[Dict[str, Any]] = None
        self._forecast_windows_evaluated: int = 0

        self._pkt_extractor: Optional[PacketFeatureExtractor] = None
        self._flow_assembler: Optional[FlowAssembler] = None
        self._window_aggregator: Optional[LiveWindowAggregator] = None

        # Bounded buffers for cohesive end-of-session SQLite/Alert persistence (no raw IPs/payloads)
        self._persisted_det_predictions: Deque[Dict[str, Any]] = deque(maxlen=MAX_DETECTION_DETAIL_RECORDS)
        self._persisted_fc_windows: Deque[Dict[str, Any]] = deque(maxlen=1440)
        self._persistence_summary: Dict[str, Any] = {
            "persist_history": True,
            "detection_saved": False,
            "forecasting_saved": False,
            "detection_session_id": None,
            "forecasting_session_id": None,
            "alerts_generated": 0,
            "warnings": [],
        }

    def _is_detection_ready(self) -> bool:
        return self._detection_service is not None and self._detection_service.is_ready()

    def _is_forecasting_ready(self) -> bool:
        return self._forecasting_service is not None and self._forecasting_service.is_ready()

    def _open_reader(
        self,
        *,
        interface: Optional[str],
        promiscuous: bool,
        read_timeout_ms: int,
        bpf_filter: Optional[str],
    ) -> NpcapLiveReader:
        if self._reader_factory is not None:
            return self._reader_factory(
                interface=interface,
                promiscuous=promiscuous,
                read_timeout_ms=read_timeout_ms,
                bpf_filter=bpf_filter,
            )
        backend = self._backend_factory() if self._backend_factory is not None else None
        return NpcapLiveReader(
            interface=interface,
            promiscuous=promiscuous,
            read_timeout_ms=read_timeout_ms,
            bpf_filter=bpf_filter,
            backend=backend,
        )

    def start(
        self,
        *,
        interface: Optional[str] = None,
        promiscuous: bool = False,
        read_timeout_ms: int = 250,
        bpf_filter: Optional[str] = None,
        persist_history: bool = True,
        empty_window_policy: str = "break_on_empty",
    ) -> Dict[str, Any]:
        """
        Validates interface configuration, opens `NpcapLiveReader`, and launches exactly
        one capture thread and one analysis worker thread. Rejects duplicate starts.
        """
        if interface is not None:
            if not isinstance(interface, str) or not interface.strip():
                raise ValueError("interface must be a non-empty string or None.")
            interface = interface.strip()
        if not isinstance(promiscuous, bool):
            raise ValueError("promiscuous must be a boolean.")
        if empty_window_policy not in VALID_EMPTY_WINDOW_POLICIES:
            raise ValueError(
                f"empty_window_policy must be one of {VALID_EMPTY_WINDOW_POLICIES}, got {empty_window_policy!r}."
            )

        with self._state_lock:
            cap_alive = self._capture_thread is not None and self._capture_thread.is_alive()
            ana_alive = self._analysis_thread is not None and self._analysis_thread.is_alive()
            if self._session_state in (SESSION_STATE_RUNNING, SESSION_STATE_STOPPING) or cap_alive or ana_alive:
                raise LiveSessionConflictError(
                    f"Live capture session '{self._session_id}' is already {self._session_state}."
                )

            # Open Npcap reader synchronously so invalid interface / access errors fail upfront
            reader = self._open_reader(
                interface=interface,
                promiscuous=promiscuous,
                read_timeout_ms=read_timeout_ms,
                bpf_filter=bpf_filter,
            )

            self._reset_session_telemetry(initial=False)
            self._session_id = f"live_{uuid.uuid4().hex[:12]}"
            self._session_state = SESSION_STATE_RUNNING
            self._started_at_wall = self._clock_fn()
            self._persist_history = bool(persist_history)
            self._persistence_summary["persist_history"] = self._persist_history

            iface = reader.interface_info
            # Store sanitized interface metadata (no IP strings leaked in public API snapshot)
            self._interface_meta = {
                "device_name": iface.name,
                "friendly_name": iface.friendly_name,
                "description": iface.description,
                "is_wifi": iface.is_wifi,
                "is_loopback": iface.is_loopback,
                "link_type": reader.diagnostics.link_type,
                "link_type_name": reader.diagnostics.link_type_name,
                "npcap_version": reader.diagnostics.npcap_version,
                "direction_configured": bool(iface.ipv4_addresses or iface.ipv4_subnets),
            }
            self._capture_diagnostics = reader.diagnostics

            # PacketFeatureExtractor uses local interface IP/subnets internally for directional classification only
            self._pkt_extractor = PacketFeatureExtractor(
                local_ips=iface.ipv4_addresses,
                local_subnets=iface.ipv4_subnets,
            )
            self._flow_assembler = FlowAssembler(
                idle_timeout_sec=self._flow_idle_timeout_sec,
                active_timeout_sec=self._flow_active_timeout_sec,
            )
            self._window_aggregator = LiveWindowAggregator(
                window_size_seconds=self._window_size_seconds,
                timestamp_source="end_ts",
                empty_window_policy=empty_window_policy,
            )

            stop_event = threading.Event()
            pkt_queue: queue.Queue[Optional[ParsedPacket]] = queue.Queue(maxsize=self._max_queue_size)

            self._reader = reader
            self._stop_event = stop_event
            self._packet_queue = pkt_queue

            cap_thread = threading.Thread(
                target=self._capture_loop,
                args=(reader, pkt_queue, stop_event),
                name=f"live-capture-{self._session_id}",
                daemon=True,
            )
            ana_thread = threading.Thread(
                target=self._analysis_loop,
                args=(pkt_queue, stop_event),
                name=f"live-analysis-{self._session_id}",
                daemon=True,
            )
            self._capture_thread = cap_thread
            self._analysis_thread = ana_thread

            cap_thread.start()
            ana_thread.start()

            return self.get_status()

    def _enqueue_sentinel(self, pkt_queue: "queue.Queue[Optional[ParsedPacket]]") -> None:
        """Reliably pushes the shutdown sentinel without deadlocking on a full queue."""
        try:
            pkt_queue.put_nowait(None)
            return
        except queue.Full:
            pass
        # Evict oldest queued packet and mark overflow so worker still wakes and shuts down cleanly
        try:
            pkt_queue.get_nowait()
        except queue.Empty:
            pass
        with self._state_lock:
            self._packets_dropped_queue += 1
            self._queue_overflowed = True
            self._data_loss_event.set()
        try:
            pkt_queue.put(None, timeout=0.5)
        except queue.Full:
            pass

    def _capture_loop(
        self,
        reader: NpcapLiveReader,
        pkt_queue: "queue.Queue[Optional[ParsedPacket]]",
        stop_event: threading.Event,
    ) -> None:
        try:
            for pkt in reader.read_packets():
                if stop_event.is_set():
                    break
                with self._state_lock:
                    self._packets_captured += 1
                try:
                    pkt_queue.put_nowait(pkt)
                except queue.Full:
                    with self._state_lock:
                        self._packets_dropped_queue += 1
                        self._queue_overflowed = True
                        self._data_loss_event.set()
        except Exception as exc:
            logger.error("Live capture worker failed: %s", exc)
            with self._state_lock:
                self._capture_failed = True
                self._last_error = str(exc)
                self._data_loss_event.set()
            stop_event.set()
        finally:
            try:
                reader.stop(reason="capture_loop_exit")
            except Exception:
                pass
            try:
                reader.close()
            except Exception:
                pass
            self._enqueue_sentinel(pkt_queue)

    def _apply_data_loss_reset(self, reason: str) -> None:
        """Invalidates forecasting continuity whenever packet loss or capture error occurs."""
        with self._state_lock:
            win_agg = self._window_aggregator
            if win_agg is not None:
                win_agg.record_capture_gap(reason)
            if self._is_forecasting_ready():
                self._forecasting_state = FORECAST_STATE_GAP_RESET
                self._forecasting_reason = (
                    f"Forecast continuity reset ({reason}); waiting for 3 clean consecutive 60s windows."
                )
            else:
                self._forecasting_state = FORECAST_STATE_UNAVAILABLE
                self._forecasting_reason = "Forecasting model service is unavailable."
            self._latest_forecast = None

    def _handle_window_evaluations(self, evals: List[WindowEvaluationResult]) -> None:
        if not evals:
            return
        fc_service = self._forecasting_service
        fc_ready = self._is_forecasting_ready()

        for res in evals:
            if not fc_ready or fc_service is None:
                with self._state_lock:
                    self._forecasting_state = FORECAST_STATE_UNAVAILABLE
                    self._forecasting_reason = "Forecasting model service is unavailable."
                continue

            if res.status == "gap_reset":
                with self._state_lock:
                    self._forecasting_state = FORECAST_STATE_GAP_RESET
                    self._forecasting_reason = res.reason
                    self._latest_forecast = None
                continue

            if res.status == "warming_up" or res.features is None:
                with self._state_lock:
                    self._forecasting_state = FORECAST_STATE_WARMING_UP
                    self._forecasting_reason = res.reason
                continue

            # Only invoke ForecastingService when LiveWindowAggregator emits a verified 29-feature vector
            try:
                fc_res, status_code = fc_service.forecast_windows({"windows": [res.features]})
                if status_code != 200 or not fc_res.get("predictions"):
                    msg = fc_res.get("message", f"Forecasting service returned status {status_code}")
                    with self._state_lock:
                        self._forecasting_state = FORECAST_STATE_GAP_RESET
                        self._forecasting_reason = f"Forecasting validation error: {msg}"
                        self._latest_forecast = None
                    continue

                raw_pred = dict(fc_res["predictions"][0])
                raw_pred["window_timestamp"] = res.window_timestamp
                tgt_s, tgt_e = _compute_next_window_bounds(res.window_timestamp)
                raw_pred["target_window_start"] = tgt_s
                raw_pred["target_window_end"] = tgt_e

                with self._state_lock:
                    self._forecast_windows_evaluated += 1
                    idx = self._forecast_windows_evaluated - 1
                    raw_pred["index"] = idx
                    self._forecasting_state = FORECAST_STATE_ACTIVE
                    self._forecasting_reason = (
                        "Active: 1-minute lookahead prediction W_(t+1) from 3 consecutive 60s windows."
                    )
                    self._latest_forecast = {
                        "window_index": idx,
                        "window_timestamp": res.window_timestamp,
                        "target_window_start": tgt_s,
                        "target_window_end": tgt_e,
                        "attack_forecast": bool(raw_pred["attack_forecast"]),
                        "predicted_label": int(raw_pred["predicted_label"]),
                        "model_decision_score": float(raw_pred["model_decision_score"]),
                        "attack_probability": float(raw_pred["attack_probability"]),
                        "applied_threshold": float(raw_pred["applied_threshold"]),
                        "flow_count_in_window": res.flow_count,
                    }
                    self._persisted_fc_windows.append(raw_pred)
            except Exception as exc:
                logger.warning("Live forecasting inference failed: %s", exc)
                with self._state_lock:
                    self._persistence_summary["warnings"].append(f"Forecasting error: {exc}")

    def _score_flows_batch(self, flows: List[AssembledFlow]) -> None:
        if not flows:
            return

        with self._state_lock:
            win_agg = self._window_aggregator
            capture_healthy = not (self._capture_failed or self._queue_overflowed)

        # 1. Score batch via DetectionService if ready
        det_service = self._detection_service
        det_ready = self._is_detection_ready() and det_service is not None
        det_preds: Optional[List[Dict[str, Any]]] = None
        det_warning: Optional[str] = None

        if det_ready and det_service is not None:
            try:
                det_res, status_code = det_service.detect_flows(
                    {"flows": [flow.features for flow in flows]}
                )
                if status_code == 200:
                    det_preds = det_res.get("predictions", [])
                else:
                    det_warning = f"Detection warning: {det_res.get('message', f'Detection returned HTTP {status_code}')}"
            except Exception as exc:
                logger.warning("Live detection batch scoring failed: %s", exc)
                det_warning = f"Detection error: {exc}"

        with self._state_lock:
            self._flows_completed += len(flows)
            if det_warning:
                self._persistence_summary["warnings"].append(det_warning)
            if det_preds is not None:
                self._detection_batches_scored += 1
                for flow, pred in zip(flows, det_preds):
                    sanitized = _sanitize_flow_prediction(flow, pred)
                    lbl = sanitized["predicted_label"]
                    self._flows_scored += 1
                    self._class_distribution[lbl] = self._class_distribution.get(lbl, 0) + 1
                    if sanitized["is_attack"]:
                        self._attacks_detected += 1
                        self._latest_threat_results.append(sanitized)
                    else:
                        self._benign_flows += 1
                    self._latest_detection_results.append(sanitized)

                    # Maintain bounded buffer for session summary persistence
                    p_copy = dict(pred)
                    p_copy["index"] = self._flows_scored - 1
                    self._persisted_det_predictions.append(p_copy)

        # 2. Always feed finalized flows into LiveWindowAggregator (even if DetectionService unavailable)
        if win_agg is not None:
            evals: List[WindowEvaluationResult] = []
            for flow in flows:
                try:
                    evals.extend(win_agg.process_flow(flow, capture_healthy=capture_healthy))
                except Exception as exc:
                    logger.warning("Window aggregator rejected flow: %s", exc)
            self._handle_window_evaluations(evals)

    def _persist_session_summaries(self) -> None:
        """Persists one cohesive Detection and/or Forecasting summary using existing services."""
        with self._state_lock:
            if not self._persist_history:
                return
            sid = self._session_id or f"live_{uuid.uuid4().hex[:12]}"
            friendly = self._interface_meta.get("friendly_name") or "Wi-Fi"
            det_preds = list(self._persisted_det_predictions)
            fc_windows = list(self._persisted_fc_windows)
            flows_completed = self._flows_completed
            fc_diag = (
                self._window_aggregator.diagnostics.to_dict()
                if self._window_aggregator is not None
                else {}
            )

        alerts_total = 0

        # 1. Persist Detection summary session + triggers AlertService
        if det_preds and self._detection_service is not None:
            det_payload = {"status": "success", "count": len(det_preds), "predictions": det_preds}
            try:
                ok, created_sid, err = self._detection_service.persist_session(
                    result_data=det_payload,
                    filename=f"live_capture_{friendly}.npcap",
                    session_id=f"{sid}_det",
                    db_path=self._db_path,
                    notes=f"Live Wi-Fi capture session ({flows_completed} completed flows).",
                )
                alerts_total += int(det_payload.get("alerts_generated", 0))
                with self._state_lock:
                    self._persistence_summary["detection_saved"] = bool(ok)
                    self._persistence_summary["detection_session_id"] = created_sid
                    if err:
                        self._persistence_summary["warnings"].append(f"Detection DB warning: {err}")
                    if det_payload.get("alert_warning"):
                        self._persistence_summary["warnings"].append(str(det_payload["alert_warning"]))
            except Exception as exc:
                logger.warning("Live detection persistence failed cleanly: %s", exc)
                with self._state_lock:
                    self._persistence_summary["warnings"].append(f"Detection persistence error: {exc}")

        # 2. Persist Forecasting summary session + triggers AlertService
        if fc_windows and self._forecasting_service is not None:
            th = (
                float(self._forecasting_service.predictor.threshold)
                if self._forecasting_service.predictor is not None
                else FROZEN_FORECASTING_THRESHOLD
            )
            fc_payload = {
                "status": "success",
                "count": len(fc_windows),
                "applied_threshold": round(th, 4),
                "predictions": fc_windows,
            }
            fc_diag_compat = {
                "raw_rows": flows_completed,
                "valid_rows": flows_completed,
                "windows_aggregated": fc_diag.get("windows_finalized", len(fc_windows) + 2),
                "valid_samples": len(fc_windows),
                "gaps_detected": fc_diag.get("gaps_detected", 0),
                "imputed_packet_rate_median": 0.0,
            }
            try:
                ok, created_sid, err = self._forecasting_service.persist_session(
                    forecast_result=fc_payload,
                    diagnostics=fc_diag_compat,
                    filename=f"live_forecast_{friendly}.npcap",
                    session_id=f"{sid}_fc",
                    db_path=self._db_path,
                )
                alerts_total += int(fc_payload.get("alerts_generated", 0))
                with self._state_lock:
                    self._persistence_summary["forecasting_saved"] = bool(ok)
                    self._persistence_summary["forecasting_session_id"] = created_sid
                    if err:
                        self._persistence_summary["warnings"].append(f"Forecasting DB warning: {err}")
                    if fc_payload.get("alert_warning"):
                        self._persistence_summary["warnings"].append(str(fc_payload["alert_warning"]))
            except Exception as exc:
                logger.warning("Live forecasting persistence failed cleanly: %s", exc)
                with self._state_lock:
                    self._persistence_summary["warnings"].append(f"Forecasting persistence error: {exc}")

        with self._state_lock:
            self._persistence_summary["alerts_generated"] = alerts_total

    def _analysis_loop(
        self,
        pkt_queue: "queue.Queue[Optional[ParsedPacket]]",
        stop_event: threading.Event,
    ) -> None:
        pending_flows: List[AssembledFlow] = []
        last_sweep_mono = time.monotonic()
        last_detect_flush_mono = time.monotonic()
        saw_sentinel = False

        try:
            while not saw_sentinel:
                if self._data_loss_event.is_set():
                    self._data_loss_event.clear()
                    with self._state_lock:
                        reason = "capture_error" if self._capture_failed else "packet_queue_overflow"
                    self._apply_data_loss_reset(reason)

                # Wait briefly for next packet or wake periodically for clock sweeps
                try:
                    item = pkt_queue.get(timeout=self._poll_interval_sec)
                except queue.Empty:
                    item = None
                    timed_out = True
                else:
                    timed_out = False

                if not timed_out:
                    if item is None:
                        saw_sentinel = True
                    else:
                        batch_pkts = [item]
                        # Drain small burst upfront for efficiency without starving sweeps
                        while len(batch_pkts) < 64:
                            try:
                                nxt = pkt_queue.get_nowait()
                            except queue.Empty:
                                break
                            if nxt is None:
                                saw_sentinel = True
                                break
                            batch_pkts.append(nxt)

                        with self._state_lock:
                            pkt_ext = self._pkt_extractor
                            assembler = self._flow_assembler
                        for pkt in batch_pkts:
                            if pkt_ext is not None:
                                pkt_ext.process_packet(pkt)
                            if assembler is not None:
                                pending_flows.extend(assembler.process_packet(pkt))
                            with self._state_lock:
                                self._packets_processed += 1

                # Re-check data-loss after burst drain before window evaluation
                if self._data_loss_event.is_set():
                    self._data_loss_event.clear()
                    with self._state_lock:
                        reason = "capture_error" if self._capture_failed else "packet_queue_overflow"
                    self._apply_data_loss_reset(reason)

                mono_now = time.monotonic()

                # Periodic clock-driven flow expiration and 60s window rollover (even during quiet traffic)
                if (mono_now - last_sweep_mono) >= self._sweep_interval_sec:
                    wall_now = self._clock_fn()
                    with self._state_lock:
                        assembler = self._flow_assembler
                        win_agg = self._window_aggregator
                        capture_healthy = not (self._capture_failed or self._queue_overflowed)
                    if assembler is not None:
                        try:
                            pending_flows.extend(assembler.sweep_expired(wall_now))
                        except ValueError:
                            pass
                    if win_agg is not None and not pending_flows:
                        try:
                            evals = win_agg.advance_to(wall_now, capture_healthy=capture_healthy)
                            self._handle_window_evaluations(evals)
                        except ValueError:
                            pass
                    last_sweep_mono = mono_now

                # Score completed flows in bounded batches or on flush interval
                if len(pending_flows) >= self._detection_batch_size or (
                    pending_flows and (mono_now - last_detect_flush_mono) >= self._detection_flush_interval_sec
                ):
                    to_score = pending_flows
                    pending_flows = []
                    self._score_flows_batch(to_score)
                    last_detect_flush_mono = mono_now

                if stop_event.is_set() and pkt_queue.empty():
                    # Capture worker may still push sentinel momentarily; exit if capture thread already done
                    with self._state_lock:
                        cap_done = self._capture_thread is None or not self._capture_thread.is_alive()
                    if cap_done:
                        break

        except Exception as exc:
            logger.error("Live analysis worker failed: %s", exc, exc_info=True)
            with self._state_lock:
                self._capture_failed = True
                self._last_error = f"Analysis worker error: {exc}"
        finally:
            # Flush remaining queued packets & active flows safely upon stop
            try:
                with self._state_lock:
                    pkt_ext = self._pkt_extractor
                    assembler = self._flow_assembler
                    win_agg = self._window_aggregator
                while not pkt_queue.empty():
                    try:
                        rem = pkt_queue.get_nowait()
                    except queue.Empty:
                        break
                    if rem is not None:
                        if pkt_ext is not None:
                            pkt_ext.process_packet(rem)
                        if assembler is not None:
                            pending_flows.extend(assembler.process_packet(rem))
                        with self._state_lock:
                            self._packets_processed += 1

                if assembler is not None:
                    pending_flows.extend(assembler.flush())
                if pending_flows:
                    self._score_flows_batch(pending_flows)
                    pending_flows = []

                # Seal trailing active window only if session stopped normally without data loss
                if win_agg is not None:
                    with self._state_lock:
                        healthy_end = not (self._capture_failed or self._queue_overflowed)
                    if healthy_end:
                        self._handle_window_evaluations(win_agg.flush())
                    else:
                        win_agg.record_capture_gap("shutdown_after_data_loss")
            except Exception as flush_exc:
                logger.warning("Live shutdown flush warning: %s", flush_exc)

            self._persist_session_summaries()

            with self._state_lock:
                self._stopped_at_wall = self._clock_fn()
                self._session_state = SESSION_STATE_ERROR if self._capture_failed else SESSION_STATE_STOPPED

    def stop(self, timeout_sec: float = 5.0) -> Dict[str, Any]:
        """
        Gracefully stops the active live capture session, waits up to `timeout_sec`
        for capture and analysis threads to drain and flush flows, closes Npcap,
        and returns the final sanitized status snapshot. Safe to call repeatedly.
        """
        with self._state_lock:
            reader = self._reader
            cap_thread = self._capture_thread
            ana_thread = self._analysis_thread
            stop_event = self._stop_event
            pkt_queue = self._packet_queue

            was_active = self._session_state in (SESSION_STATE_RUNNING, SESSION_STATE_STOPPING)
            if was_active:
                self._session_state = SESSION_STATE_STOPPING

        if stop_event is not None:
            stop_event.set()
        if reader is not None:
            try:
                reader.stop(reason="session_stop_requested")
            except Exception:
                pass

        per_thread_timeout = max(0.5, float(timeout_sec))
        current_tid = threading.get_ident()

        if cap_thread is not None and cap_thread.ident != current_tid:
            cap_thread.join(timeout=per_thread_timeout)
        if pkt_queue is not None and (cap_thread is None or not cap_thread.is_alive()):
            # Guarantee sentinel exists if capture thread finished abnormally
            try:
                pkt_queue.put_nowait(None)
            except queue.Full:
                pass
        if ana_thread is not None and ana_thread.ident != current_tid:
            ana_thread.join(timeout=per_thread_timeout)

        if reader is not None:
            try:
                reader.close()
            except Exception:
                pass

        with self._state_lock:
            cap_alive = self._capture_thread is not None and self._capture_thread.is_alive()
            ana_alive = self._analysis_thread is not None and self._analysis_thread.is_alive()
            if not cap_alive and not ana_alive:
                if self._session_state in (SESSION_STATE_RUNNING, SESSION_STATE_STOPPING):
                    self._session_state = SESSION_STATE_ERROR if self._capture_failed else SESSION_STATE_STOPPED
                    if self._stopped_at_wall is None:
                        self._stopped_at_wall = self._clock_fn()
                self._reader = None
            status = self.get_status()
            status["was_running"] = was_active
            return status

    def get_status(self) -> Dict[str, Any]:
        """
        Returns a complete, thread-safe, sanitized live session snapshot containing
        zero raw packets, payloads, or raw IP addresses.
        """
        with self._state_lock:
            pkt_snap = self._pkt_extractor.snapshot() if self._pkt_extractor is not None else {}
            flow_diag = self._flow_assembler.diagnostics.to_dict() if self._flow_assembler is not None else {}
            active_flows_count = len(self._flow_assembler._active_flows) if self._flow_assembler is not None else 0
            win_snap = self._window_aggregator.status_snapshot() if self._window_aggregator is not None else {}

            cap_diag: Optional[Dict[str, Any]] = None
            if self._capture_diagnostics is not None:
                cap_diag = self._capture_diagnostics.to_dict()

            total_scored = self._flows_scored
            attack_rate = round((self._attacks_detected / total_scored) * 100.0, 2) if total_scored > 0 else 0.0
            q_size = self._packet_queue.qsize() if self._packet_queue is not None else 0

            cap_alive = self._capture_thread is not None and self._capture_thread.is_alive()
            ana_alive = self._analysis_thread is not None and self._analysis_thread.is_alive()

            fc_th = (
                round(float(self._forecasting_service.predictor.threshold), 4)
                if self._forecasting_service is not None and self._forecasting_service.predictor is not None
                else FROZEN_FORECASTING_THRESHOLD
            )

            return {
                "status": "success",
                "session_id": self._session_id,
                "session_state": self._session_state,
                "started_at": self._started_at_wall,
                "stopped_at": self._stopped_at_wall,
                "last_error": self._last_error,
                "interface": dict(self._interface_meta),
                "threads": {
                    "capture_alive": cap_alive,
                    "analysis_alive": ana_alive,
                },
                "counters": {
                    "packets_captured": self._packets_captured,
                    "packets_processed": self._packets_processed,
                    "packets_dropped_queue": self._packets_dropped_queue,
                    "queue_overflowed": self._queue_overflowed,
                    "queue_size": q_size,
                    "queue_capacity": self._max_queue_size,
                    "active_flows": active_flows_count,
                    "flows_completed": self._flows_completed,
                    "flows_scored": total_scored,
                    "attacks_detected": self._attacks_detected,
                    "benign_flows": self._benign_flows,
                    "attack_rate": attack_rate,
                },
                "packet_telemetry": pkt_snap,
                "detection": {
                    "model_ready": self._is_detection_ready(),
                    "batches_scored": self._detection_batches_scored,
                    "class_distribution": dict(self._class_distribution),
                    "latest_results": list(self._latest_detection_results),
                    "latest_threats": list(self._latest_threat_results),
                    "assembler_diagnostics": flow_diag,
                },
                "forecasting": {
                    "state": self._forecasting_state,
                    "model_ready": self._is_forecasting_ready(),
                    "reason": self._forecasting_reason,
                    "applied_threshold": fc_th,
                    "windows_evaluated": self._forecast_windows_evaluated,
                    "latest_forecast": dict(self._latest_forecast) if self._latest_forecast is not None else None,
                    "window_status": win_snap,
                },
                "capture_diagnostics": cap_diag,
                "persistence": {
                    "persist_history": self._persistence_summary["persist_history"],
                    "detection_saved": self._persistence_summary["detection_saved"],
                    "forecasting_saved": self._persistence_summary["forecasting_saved"],
                    "detection_session_id": self._persistence_summary["detection_session_id"],
                    "forecasting_session_id": self._persistence_summary["forecasting_session_id"],
                    "alerts_generated": self._persistence_summary["alerts_generated"],
                    "warnings": list(self._persistence_summary["warnings"]),
                },
            }


__all__ = [
    "LiveSessionError",
    "LiveSessionConflictError",
    "SESSION_STATE_IDLE",
    "SESSION_STATE_RUNNING",
    "SESSION_STATE_STOPPING",
    "SESSION_STATE_STOPPED",
    "SESSION_STATE_ERROR",
    "FORECAST_STATE_WARMING_UP",
    "FORECAST_STATE_ACTIVE",
    "FORECAST_STATE_GAP_RESET",
    "FORECAST_STATE_UNAVAILABLE",
    "LiveSessionCoordinator",
]
