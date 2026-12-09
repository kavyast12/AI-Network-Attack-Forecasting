"""
Live Rolling 60-Second Window Aggregator (Task 5B-2).

Converts finalized `AssembledFlow` objects into the exact 29-feature chronological
window representations required by the frozen 1-minute attack forecasting model
(`ForecastingPredictor` / `ForecastingService`).

Design & Privacy Guarantees:
- Operates strictly on finalized `AssembledFlow` objects (`features` + `metadata`).
- Bounded O(1)-history memory: retains at most 3 consecutive finalized window summaries
  (`W_(t-2)`, `W_(t-1)`, `W_t`) and clears per-window IP/port sets immediately upon
  window close so raw IP addresses never persist in outputs or beyond the active 60s window.
- Strict continuity & zero fabrication: never emits a 29-feature prediction payload during
  warm-up (< 3 consecutive windows) or across capture gaps (`delta_t != window_size_seconds`).
- Explicit empty-window policy: defaults to `'break_on_empty'` matching batch `ForecastingAggregator`
  semantics (no synthetic all-zero traffic windows fabricated), with optional `'zero_if_healthy'`
  only when `advance_to(..., capture_healthy=True)` explicitly confirms a healthy silent link.
- Zero external dependencies beyond Python stdlib (`collections`, `dataclasses`, `datetime`, `math`).
"""

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import math
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

from src.ingestion.flow_assembler import AssembledFlow


# =============================================================================
# Exact 29-Feature Manifest (Frozen Forecasting Model Input Contract)
# =============================================================================

BASE_FORECASTING_FEATURES: Tuple[str, ...] = (
    "flow_count",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "total_fwd_packets",
    "total_bwd_packets",
    "mean_flow_duration",
    "max_flow_duration",
    "mean_packet_rate",
    "syn_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "unique_dest_ports",
    "unique_src_ips",
    "unique_dest_ips",
)

LAG1_FORECASTING_FEATURES: Tuple[str, ...] = (
    "flow_count_lag1",
    "total_fwd_bytes_lag1",
    "total_bwd_bytes_lag1",
    "mean_packet_rate_lag1",
    "syn_flag_count_lag1",
    "rst_flag_count_lag1",
    "unique_dest_ports_lag1",
    "unique_src_ips_lag1",
)

LAG2_FORECASTING_FEATURES: Tuple[str, ...] = (
    "flow_count_lag2",
    "mean_packet_rate_lag2",
    "syn_flag_count_lag2",
    "unique_dest_ports_lag2",
)

DELTA_FORECASTING_FEATURES: Tuple[str, ...] = (
    "flow_count_delta_1",
    "packet_rate_delta_1",
    "unique_ports_delta_1",
)

EXPECTED_FORECASTING_FEATURES: Tuple[str, ...] = (
    BASE_FORECASTING_FEATURES
    + LAG1_FORECASTING_FEATURES
    + LAG2_FORECASTING_FEATURES
    + DELTA_FORECASTING_FEATURES
)

_REQUIRED_FLOW_FEATURE_KEYS: Tuple[str, ...] = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Packets/s",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
)

VALID_EMPTY_WINDOW_POLICIES = ("break_on_empty", "zero_if_healthy")


def _format_utc_window_iso(window_start_ts: float) -> str:
    """Formats floored window epoch seconds cleanly as naive UTC '%Y-%m-%d %H:%M:%S'."""
    dt = datetime.fromtimestamp(float(window_start_ts), tz=timezone.utc).replace(tzinfo=None)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


# =============================================================================
# Data Structures
# =============================================================================

@dataclass(frozen=True, slots=True)
class WindowSummary:
    """Immutable 14-feature scalar summary of a finalized 60-second window (no raw IPs retained)."""
    window_start_ts: float
    window_timestamp: str
    flow_count: float
    total_fwd_bytes: float
    total_bwd_bytes: float
    total_fwd_packets: float
    total_bwd_packets: float
    mean_flow_duration: float
    max_flow_duration: float
    mean_packet_rate: float
    syn_flag_count: float
    rst_flag_count: float
    psh_flag_count: float
    unique_dest_ports: float
    unique_src_ips: float
    unique_dest_ips: float


@dataclass(frozen=True, slots=True)
class WindowEvaluationResult:
    """Result emitted when a 60-second observation window closes."""
    status: str  # 'warming_up' | 'ready' | 'gap_reset'
    window_start_ts: float
    window_timestamp: str
    consecutive_windows: int
    windows_needed: int
    flow_count: int
    features: Optional[Dict[str, float]]
    feature_order: Tuple[str, ...]
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "window_start_ts": self.window_start_ts,
            "window_timestamp": self.window_timestamp,
            "consecutive_windows": self.consecutive_windows,
            "windows_needed": self.windows_needed,
            "flow_count": self.flow_count,
            "features": dict(self.features) if self.features is not None else None,
            "feature_order": list(self.feature_order),
            "reason": self.reason,
        }


@dataclass
class LiveAggregatorDiagnostics:
    """Accounting and health telemetry for `LiveWindowAggregator`."""
    window_size_seconds: int = 60
    empty_window_policy: str = "break_on_empty"
    flows_ingested: int = 0
    flows_invalid_rejected: int = 0
    late_flows_dropped: int = 0
    windows_finalized: int = 0
    empty_windows_skipped: int = 0
    empty_windows_zero_filled: int = 0
    gaps_detected: int = 0
    ready_feature_vectors_emitted: int = 0
    state: str = "warming_up"
    consecutive_valid_windows: int = 0
    current_window_start_ts: Optional[float] = None
    current_window_flow_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class _ActiveWindowBucket:
    """
    Bounded per-window scalar accumulators plus ephemeral endpoint cardinality sets.
    Sets are discarded cleanly when the window finalizes into a `WindowSummary`.
    """

    __slots__ = (
        "start_ts",
        "flow_count",
        "total_fwd_bytes",
        "total_bwd_bytes",
        "total_fwd_packets",
        "total_bwd_packets",
        "sum_flow_duration",
        "max_flow_duration",
        "sum_packet_rate",
        "syn_flag_count",
        "rst_flag_count",
        "psh_flag_count",
        "dest_ports",
        "src_ips",
        "dest_ips",
    )

    def __init__(self, start_ts: float):
        self.start_ts: float = float(start_ts)
        self.flow_count: int = 0
        self.total_fwd_bytes: float = 0.0
        self.total_bwd_bytes: float = 0.0
        self.total_fwd_packets: float = 0.0
        self.total_bwd_packets: float = 0.0
        self.sum_flow_duration: float = 0.0
        self.max_flow_duration: float = 0.0
        self.sum_packet_rate: float = 0.0
        self.syn_flag_count: float = 0.0
        self.rst_flag_count: float = 0.0
        self.psh_flag_count: float = 0.0
        self.dest_ports: Set[int] = set()
        self.src_ips: Set[str] = set()
        self.dest_ips: Set[str] = set()

    def add_validated_flow(
        self,
        *,
        fwd_bytes: float,
        bwd_bytes: float,
        fwd_pkts: float,
        bwd_pkts: float,
        duration: float,
        packet_rate: float,
        syn: float,
        rst: float,
        psh: float,
        dst_port: int,
        src_ip: str,
        dst_ip: str,
    ) -> None:
        if self.flow_count == 0:
            self.max_flow_duration = duration
        elif duration > self.max_flow_duration:
            self.max_flow_duration = duration

        self.flow_count += 1
        self.total_fwd_bytes += fwd_bytes
        self.total_bwd_bytes += bwd_bytes
        self.total_fwd_packets += fwd_pkts
        self.total_bwd_packets += bwd_pkts
        self.sum_flow_duration += duration
        self.sum_packet_rate += packet_rate
        self.syn_flag_count += syn
        self.rst_flag_count += rst
        self.psh_flag_count += psh
        self.dest_ports.add(dst_port)
        self.src_ips.add(src_ip)
        self.dest_ips.add(dst_ip)

    def finalize_and_clear(self) -> WindowSummary:
        n = self.flow_count
        summary = WindowSummary(
            window_start_ts=self.start_ts,
            window_timestamp=_format_utc_window_iso(self.start_ts),
            flow_count=float(n),
            total_fwd_bytes=float(self.total_fwd_bytes),
            total_bwd_bytes=float(self.total_bwd_bytes),
            total_fwd_packets=float(self.total_fwd_packets),
            total_bwd_packets=float(self.total_bwd_packets),
            mean_flow_duration=float(self.sum_flow_duration / n) if n > 0 else 0.0,
            max_flow_duration=float(self.max_flow_duration) if n > 0 else 0.0,
            mean_packet_rate=float(self.sum_packet_rate / n) if n > 0 else 0.0,
            syn_flag_count=float(self.syn_flag_count),
            rst_flag_count=float(self.rst_flag_count),
            psh_flag_count=float(self.psh_flag_count),
            unique_dest_ports=float(len(self.dest_ports)),
            unique_src_ips=float(len(self.src_ips)),
            unique_dest_ips=float(len(self.dest_ips)),
        )
        # Immediately release ephemeral endpoint sets upon window close
        self.dest_ports.clear()
        self.src_ips.clear()
        self.dest_ips.clear()
        return summary


# =============================================================================
# Live Rolling 60-Second Window Aggregator
# =============================================================================

class LiveWindowAggregator:
    """
    Bounded-memory streaming aggregator converting finalized `AssembledFlow` records
    into exact 29-feature temporal window vectors for `ForecastingService` /
    `ForecastingPredictor`.
    """

    FEATURE_NAMES: Tuple[str, ...] = EXPECTED_FORECASTING_FEATURES

    def __init__(
        self,
        window_size_seconds: int = 60,
        timestamp_source: str = "end_ts",
        empty_window_policy: str = "break_on_empty",
        max_consecutive_zero_windows: int = 2,
    ):
        if isinstance(window_size_seconds, bool) or not isinstance(window_size_seconds, int) or window_size_seconds <= 0:
            raise ValueError(f"window_size_seconds must be a positive integer, got {window_size_seconds!r}.")
        if timestamp_source not in ("end_ts", "start_ts"):
            raise ValueError(f"timestamp_source must be 'end_ts' or 'start_ts', got {timestamp_source!r}.")
        if empty_window_policy not in VALID_EMPTY_WINDOW_POLICIES:
            raise ValueError(
                f"empty_window_policy must be one of {VALID_EMPTY_WINDOW_POLICIES}, got {empty_window_policy!r}."
            )
        if max_consecutive_zero_windows < 0:
            raise ValueError(
                f"max_consecutive_zero_windows must be non-negative, got {max_consecutive_zero_windows!r}."
            )

        self.window_size_seconds = int(window_size_seconds)
        self.timestamp_source = timestamp_source
        self.empty_window_policy = empty_window_policy
        self.max_consecutive_zero_windows = int(max_consecutive_zero_windows)

        # Retain strictly the 3 consecutive finalized windows (W_(t-2), W_(t-1), W_t)
        self._history: Deque[WindowSummary] = deque(maxlen=3)
        self._current_bucket: Optional[_ActiveWindowBucket] = None
        self._sealed_before_ts: Optional[float] = None
        self._consecutive_zero_windows: int = 0
        self._pending_gap_notice: bool = False

        self.diagnostics = LiveAggregatorDiagnostics(
            window_size_seconds=self.window_size_seconds,
            empty_window_policy=self.empty_window_policy,
        )

    def reset(self) -> None:
        """Clears active bucket, lag history, and ephemeral endpoint sets."""
        if self._current_bucket is not None:
            self._current_bucket.dest_ports.clear()
            self._current_bucket.src_ips.clear()
            self._current_bucket.dest_ips.clear()
        self._history.clear()
        self._current_bucket = None
        self._sealed_before_ts = None
        self._consecutive_zero_windows = 0
        self._pending_gap_notice = False
        self.diagnostics = LiveAggregatorDiagnostics(
            window_size_seconds=self.window_size_seconds,
            empty_window_policy=self.empty_window_policy,
        )

    def _floor_window(self, ts: float) -> float:
        w = float(self.window_size_seconds)
        return float(math.floor(ts / w) * w)

    @staticmethod
    def _validate_timestamp(ts: Any, label: str = "timestamp") -> float:
        if (
            isinstance(ts, bool)
            or not isinstance(ts, (int, float))
            or not math.isfinite(ts)
            or ts < 0.0
        ):
            raise ValueError(f"Invalid {label}: {ts!r}. Must be a finite non-negative number.")
        return float(ts)

    def _extract_and_validate_flow(self, flow: AssembledFlow) -> Dict[str, Any]:
        """Validates AssembledFlow features and metadata upfront without mutating state."""
        if not isinstance(flow, AssembledFlow):
            raise TypeError(f"Expected AssembledFlow instance, got {type(flow).__name__}.")

        meta = flow.metadata
        feats = flow.features
        if not isinstance(meta, dict) or not isinstance(feats, dict):
            raise ValueError("AssembledFlow must carry dict metadata and features.")

        if self.timestamp_source not in meta:
            raise ValueError(f"AssembledFlow.metadata missing required timestamp key {self.timestamp_source!r}.")
        ts = self._validate_timestamp(meta[self.timestamp_source], label=f"metadata[{self.timestamp_source!r}]")

        src_ip_raw = meta.get("src_ip")
        dst_ip_raw = meta.get("dst_ip")
        if not isinstance(src_ip_raw, str) or not src_ip_raw.strip():
            raise ValueError(f"Invalid AssembledFlow src_ip: {src_ip_raw!r}.")
        if not isinstance(dst_ip_raw, str) or not dst_ip_raw.strip():
            raise ValueError(f"Invalid AssembledFlow dst_ip: {dst_ip_raw!r}.")

        numeric_vals: Dict[str, float] = {}
        for key in _REQUIRED_FLOW_FEATURE_KEYS:
            if key not in feats:
                raise ValueError(f"AssembledFlow.features missing required key {key!r}.")
            val = feats[key]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                raise ValueError(f"Non-finite or invalid feature {key!r}: {val!r}.")
            fval = float(val)
            if key != "Destination Port" and fval < 0.0:
                raise ValueError(f"Negative value for non-negative feature {key!r}: {fval!r}.")
            numeric_vals[key] = fval

        if "dst_port" in meta and not isinstance(meta["dst_port"], bool) and isinstance(meta["dst_port"], int):
            dst_port = int(meta["dst_port"])
        else:
            dst_port = int(round(numeric_vals["Destination Port"]))

        return {
            "ts": ts,
            "win_start": self._floor_window(ts),
            "fwd_bytes": numeric_vals["Total Length of Fwd Packets"],
            "bwd_bytes": numeric_vals["Total Length of Bwd Packets"],
            "fwd_pkts": numeric_vals["Total Fwd Packets"],
            "bwd_pkts": numeric_vals["Total Backward Packets"],
            "duration": numeric_vals["Flow Duration"],
            "packet_rate": numeric_vals["Flow Packets/s"],
            "syn": numeric_vals["SYN Flag Count"],
            "rst": numeric_vals["RST Flag Count"],
            "psh": numeric_vals["PSH Flag Count"],
            "dst_port": dst_port,
            "src_ip": src_ip_raw.strip(),
            "dst_ip": dst_ip_raw.strip(),
        }

    def _build_verified_29_features(
        self, prev2: WindowSummary, prev1: WindowSummary, curr: WindowSummary
    ) -> Dict[str, float]:
        """Constructs and validates exact 29 forecasting features matching frozen manifest order."""
        raw: Dict[str, float] = {
            # 14 Base features from W_t
            "flow_count": float(curr.flow_count),
            "total_fwd_bytes": float(curr.total_fwd_bytes),
            "total_bwd_bytes": float(curr.total_bwd_bytes),
            "total_fwd_packets": float(curr.total_fwd_packets),
            "total_bwd_packets": float(curr.total_bwd_packets),
            "mean_flow_duration": float(curr.mean_flow_duration),
            "max_flow_duration": float(curr.max_flow_duration),
            "mean_packet_rate": float(curr.mean_packet_rate),
            "syn_flag_count": float(curr.syn_flag_count),
            "rst_flag_count": float(curr.rst_flag_count),
            "psh_flag_count": float(curr.psh_flag_count),
            "unique_dest_ports": float(curr.unique_dest_ports),
            "unique_src_ips": float(curr.unique_src_ips),
            "unique_dest_ips": float(curr.unique_dest_ips),
            # 8 Lag-1 features from W_(t-1)
            "flow_count_lag1": float(prev1.flow_count),
            "total_fwd_bytes_lag1": float(prev1.total_fwd_bytes),
            "total_bwd_bytes_lag1": float(prev1.total_bwd_bytes),
            "mean_packet_rate_lag1": float(prev1.mean_packet_rate),
            "syn_flag_count_lag1": float(prev1.syn_flag_count),
            "rst_flag_count_lag1": float(prev1.rst_flag_count),
            "unique_dest_ports_lag1": float(prev1.unique_dest_ports),
            "unique_src_ips_lag1": float(prev1.unique_src_ips),
            # 4 Lag-2 features from W_(t-2)
            "flow_count_lag2": float(prev2.flow_count),
            "mean_packet_rate_lag2": float(prev2.mean_packet_rate),
            "syn_flag_count_lag2": float(prev2.syn_flag_count),
            "unique_dest_ports_lag2": float(prev2.unique_dest_ports),
            # 3 Delta features from W_t - W_(t-1)
            "flow_count_delta_1": float(curr.flow_count - prev1.flow_count),
            "packet_rate_delta_1": float(curr.mean_packet_rate - prev1.mean_packet_rate),
            "unique_ports_delta_1": float(curr.unique_dest_ports - prev1.unique_dest_ports),
        }

        ordered: Dict[str, float] = {}
        for name in EXPECTED_FORECASTING_FEATURES:
            val = raw[name]
            if not math.isfinite(val):
                raise ValueError(f"Non-finite derived forecasting feature {name!r}: {val!r}.")
            ordered[name] = val

        if tuple(ordered.keys()) != EXPECTED_FORECASTING_FEATURES:
            raise AssertionError("Forecasting feature ordering invariant violated.")
        return ordered

    def _append_summary_and_evaluate(self, summary: WindowSummary) -> WindowEvaluationResult:
        """Records a finalized `WindowSummary`, checks continuity, and builds 29 features if ready."""
        expected_step = float(self.window_size_seconds)
        gap_occurred = self._pending_gap_notice
        self._pending_gap_notice = False

        if self._history:
            prev_ts = self._history[-1].window_start_ts
            delta = summary.window_start_ts - prev_ts
            if abs(delta - expected_step) > 1e-6:
                gap_occurred = True
                self.diagnostics.gaps_detected += 1
                self._history.clear()

        self._history.append(summary)
        self.diagnostics.windows_finalized += 1
        self._sealed_before_ts = summary.window_start_ts + expected_step

        if summary.flow_count == 0.0:
            self._consecutive_zero_windows += 1
        else:
            self._consecutive_zero_windows = 0

        consecutive = len(self._history)
        self.diagnostics.consecutive_valid_windows = consecutive

        if consecutive == 3:
            prev2, prev1, curr = self._history[0], self._history[1], self._history[2]
            # Defensive invariant: verify exact window deltas (60s, 120s)
            d1 = curr.window_start_ts - prev1.window_start_ts
            d2 = curr.window_start_ts - prev2.window_start_ts
            if abs(d1 - expected_step) <= 1e-6 and abs(d2 - (2.0 * expected_step)) <= 1e-6:
                features = self._build_verified_29_features(prev2, prev1, curr)
                self.diagnostics.ready_feature_vectors_emitted += 1
                self.diagnostics.state = "ready"
                return WindowEvaluationResult(
                    status="ready",
                    window_start_ts=summary.window_start_ts,
                    window_timestamp=summary.window_timestamp,
                    consecutive_windows=3,
                    windows_needed=0,
                    flow_count=int(summary.flow_count),
                    features=features,
                    feature_order=EXPECTED_FORECASTING_FEATURES,
                    reason="Ready: 3 consecutive 60-second windows available for W_(t+1) forecast.",
                )

        if gap_occurred:
            self.diagnostics.state = "gap_reset"
            return WindowEvaluationResult(
                status="gap_reset",
                window_start_ts=summary.window_start_ts,
                window_timestamp=summary.window_timestamp,
                consecutive_windows=consecutive,
                windows_needed=max(0, 3 - consecutive),
                flow_count=int(summary.flow_count),
                features=None,
                feature_order=(),
                reason="History reset due to temporal capture gap; collecting 3 consecutive windows.",
            )

        self.diagnostics.state = "warming_up"
        return WindowEvaluationResult(
            status="warming_up",
            window_start_ts=summary.window_start_ts,
            window_timestamp=summary.window_timestamp,
            consecutive_windows=consecutive,
            windows_needed=max(0, 3 - consecutive),
            flow_count=int(summary.flow_count),
            features=None,
            feature_order=(),
            reason=f"Warming up: {consecutive}/3 consecutive {self.window_size_seconds}s windows collected.",
        )

    def record_capture_gap(self, reason: str = "capture_failure") -> None:
        """
        Explicitly breaks lag history following a capture interruption or interface failure
        so disconnected intervals are never stitched across missing telemetry.
        """
        if self._current_bucket is not None:
            self._current_bucket.dest_ports.clear()
            self._current_bucket.src_ips.clear()
            self._current_bucket.dest_ips.clear()
            self._current_bucket = None
        if self._history:
            self.diagnostics.gaps_detected += 1
            self._pending_gap_notice = True
        self._history.clear()
        self._consecutive_zero_windows = 0
        self.diagnostics.consecutive_valid_windows = 0
        self.diagnostics.current_window_start_ts = None
        self.diagnostics.current_window_flow_count = 0
        self.diagnostics.state = "gap_reset"

    def _roll_windows_before(
        self, target_win_start: float, *, capture_healthy: bool
    ) -> List[WindowEvaluationResult]:
        """Finalizes the active bucket and handles any empty gaps up to `target_win_start`."""
        emitted: List[WindowEvaluationResult] = []
        w_sec = float(self.window_size_seconds)

        if self._current_bucket is None or target_win_start <= self._current_bucket.start_ts:
            return emitted

        # 1. Finalize the open non-empty bucket
        closed_start = self._current_bucket.start_ts
        summary = self._current_bucket.finalize_and_clear()
        self._current_bucket = None
        self.diagnostics.current_window_start_ts = None
        self.diagnostics.current_window_flow_count = 0
        emitted.append(self._append_summary_and_evaluate(summary))

        # 2. Handle intermediate empty windows in (closed_start, target_win_start)
        next_empty_ts = closed_start + w_sec
        missing_steps = int(round((target_win_start - closed_start) / w_sec)) - 1
        if missing_steps <= 0:
            return emitted

        if (
            capture_healthy
            and self.empty_window_policy == "zero_if_healthy"
            and missing_steps <= self.max_consecutive_zero_windows
        ):
            for idx in range(missing_steps):
                empty_start = next_empty_ts + (idx * w_sec)
                zero_bucket = _ActiveWindowBucket(empty_start)
                zero_summary = zero_bucket.finalize_and_clear()
                self.diagnostics.empty_windows_zero_filled += 1
                emitted.append(self._append_summary_and_evaluate(zero_summary))
        else:
            self.diagnostics.empty_windows_skipped += missing_steps
            if self._history:
                self.diagnostics.gaps_detected += 1
                self._pending_gap_notice = True
                self._history.clear()
                self._consecutive_zero_windows = 0
                self.diagnostics.consecutive_valid_windows = 0
                self.diagnostics.state = "gap_reset"
            self._sealed_before_ts = target_win_start

        return emitted

    def process_flow(
        self, flow: AssembledFlow, *, capture_healthy: bool = True
    ) -> List[WindowEvaluationResult]:
        """
        Ingests one finalized `AssembledFlow`.
        Closes prior window(s) if the flow's timestamp enters a newer 60s window and
        returns any finalized `WindowEvaluationResult` objects (typically 0 or 1).
        """
        try:
            parsed = self._extract_and_validate_flow(flow)
        except (TypeError, ValueError):
            self.diagnostics.flows_invalid_rejected += 1
            raise

        win_start = parsed["win_start"]

        if not capture_healthy:
            self.record_capture_gap("unhealthy_capture_state")

        # Late flow belonging to an already-finalized window is rejected without mutating sealed history
        if self._sealed_before_ts is not None and win_start < self._sealed_before_ts:
            self.diagnostics.late_flows_dropped += 1
            return []

        emitted: List[WindowEvaluationResult] = []
        if self._current_bucket is not None and win_start > self._current_bucket.start_ts:
            emitted.extend(self._roll_windows_before(win_start, capture_healthy=capture_healthy))

        if self._current_bucket is None:
            # Handle gap relative to previously sealed window when active bucket was None
            if (
                self._history
                and abs(win_start - (self._history[-1].window_start_ts + float(self.window_size_seconds))) > 1e-6
            ):
                missing = int(
                    round((win_start - (self._history[-1].window_start_ts + float(self.window_size_seconds))) / self.window_size_seconds)
                )
                if missing > 0:
                    self.diagnostics.empty_windows_skipped += missing
                self.diagnostics.gaps_detected += 1
                self._pending_gap_notice = True
                self._history.clear()
                self._consecutive_zero_windows = 0
                self.diagnostics.consecutive_valid_windows = 0
                self.diagnostics.state = "gap_reset"
            self._current_bucket = _ActiveWindowBucket(win_start)

        self._current_bucket.add_validated_flow(
            fwd_bytes=parsed["fwd_bytes"],
            bwd_bytes=parsed["bwd_bytes"],
            fwd_pkts=parsed["fwd_pkts"],
            bwd_pkts=parsed["bwd_pkts"],
            duration=parsed["duration"],
            packet_rate=parsed["packet_rate"],
            syn=parsed["syn"],
            rst=parsed["rst"],
            psh=parsed["psh"],
            dst_port=parsed["dst_port"],
            src_ip=parsed["src_ip"],
            dst_ip=parsed["dst_ip"],
        )
        self.diagnostics.flows_ingested += 1
        self.diagnostics.current_window_start_ts = self._current_bucket.start_ts
        self.diagnostics.current_window_flow_count = self._current_bucket.flow_count

        return emitted

    def advance_to(
        self, current_ts: float, *, capture_healthy: bool = True
    ) -> List[WindowEvaluationResult]:
        """
        Advances the window clock to `current_ts`, closing any elapsed 60s window(s)
        without waiting for another flow to arrive.
        """
        ts = self._validate_timestamp(current_ts, label="current_ts")
        target_win_start = self._floor_window(ts)

        if not capture_healthy:
            self.record_capture_gap("unhealthy_capture_tick")
            self._sealed_before_ts = target_win_start
            return []

        if self._current_bucket is not None and target_win_start > self._current_bucket.start_ts:
            return self._roll_windows_before(target_win_start, capture_healthy=True)

        return []

    def flush(self) -> List[WindowEvaluationResult]:
        """Finalizes any active trailing window cleanly and clears remaining IP sets."""
        if self._current_bucket is None:
            return []
        summary = self._current_bucket.finalize_and_clear()
        self._current_bucket = None
        self.diagnostics.current_window_start_ts = None
        self.diagnostics.current_window_flow_count = 0
        return [self._append_summary_and_evaluate(summary)]

    def process_stream(
        self, flows: Iterable[AssembledFlow], *, flush_at_end: bool = True
    ) -> List[WindowEvaluationResult]:
        """Convenience helper processing an iterable of `AssembledFlow`s cleanly."""
        results: List[WindowEvaluationResult] = []
        for flow in flows:
            results.extend(self.process_flow(flow))
        if flush_at_end:
            results.extend(self.flush())
        return results

    def status_snapshot(self) -> Dict[str, Any]:
        """Returns a thread/JSON-safe diagnostic summary without exposing any IP addresses."""
        return {
            "state": self.diagnostics.state,
            "consecutive_valid_windows": len(self._history),
            "windows_needed": max(0, 3 - len(self._history)),
            "window_size_seconds": self.window_size_seconds,
            "empty_window_policy": self.empty_window_policy,
            "current_window_start_ts": self.diagnostics.current_window_start_ts,
            "current_window_flow_count": self.diagnostics.current_window_flow_count,
            "diagnostics": self.diagnostics.to_dict(),
        }


__all__ = [
    "BASE_FORECASTING_FEATURES",
    "LAG1_FORECASTING_FEATURES",
    "LAG2_FORECASTING_FEATURES",
    "DELTA_FORECASTING_FEATURES",
    "EXPECTED_FORECASTING_FEATURES",
    "VALID_EMPTY_WINDOW_POLICIES",
    "WindowSummary",
    "WindowEvaluationResult",
    "LiveAggregatorDiagnostics",
    "LiveWindowAggregator",
]
