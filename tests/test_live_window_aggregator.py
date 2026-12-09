"""
Unit, Parity, and Integration Tests for LiveWindowAggregator (Task 5B-2).

Covers:
- Exact 29-feature manifest order matching `forecasting_model_metadata.json` & `ForecastingAggregator`
- Exact numerical parity across all 29 features (Base, Lag-1, Lag-2, Delta-1) vs `ForecastingAggregator`
- Warm-up state progression (< 3 windows produces no forecast vector)
- Discontinuous gaps, capture failures, and lag-history reset / recovery
- Empty-window policies ('break_on_empty' default vs explicit 'zero_if_healthy')
- Clock-driven `advance_to()`, `flush()`, and late out-of-order flow dropping
- Strict input validation without state mutation (NaN, Inf, missing keys, invalid types)
- Bounded memory and zero raw IP retention after window finalization
- End-to-end compatibility with frozen `ForecastingPredictor` & `ForecastingService`
"""

from datetime import datetime, timezone
import json
import math
from pathlib import Path
import tracemalloc
from typing import Any, Dict, List

import pandas as pd
import pytest

from src.app.services import ForecastingService
from src.config import Config
from src.data.forecasting_aggregator import ForecastingAggregator
from src.ingestion.flow_assembler import (
    AssembledFlow,
    EXPECTED_FEATURE_NAMES,
    FlowAssembler,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
)
from src.ingestion.live_window_aggregator import (
    EXPECTED_FORECASTING_FEATURES,
    LiveWindowAggregator,
)
from src.ingestion.pcap_parser import ParsedPacket


FORECASTING_METADATA_PATH = Path("models/saved_models/forecasting/forecasting_model_metadata.json")
FORECASTING_MODEL_PATH = Path("models/saved_models/forecasting/best_forecasting_model.joblib")


def _make_assembled_flow(
    *,
    start_ts: float,
    end_ts: float,
    src_ip: str = "192.168.1.10",
    dst_ip: str = "10.0.0.1",
    dst_port: int = 443,
    fwd_pkts: float = 5.0,
    bwd_pkts: float = 3.0,
    fwd_bytes: float = 400.0,
    bwd_bytes: float = 900.0,
    syn: float = 1.0,
    rst: float = 0.0,
    psh: float = 2.0,
) -> AssembledFlow:
    duration_us = max(0.0, (end_ts - start_ts) * 1_000_000.0)
    duration_sec = duration_us / 1_000_000.0
    pkt_rate = ((fwd_pkts + bwd_pkts) / duration_sec) if duration_sec > 0.0 else 0.0

    features: Dict[str, float] = {name: 0.0 for name in EXPECTED_FEATURE_NAMES}
    features.update(
        {
            "Destination Port": float(dst_port),
            "Flow Duration": float(duration_us),
            "Total Fwd Packets": float(fwd_pkts),
            "Total Backward Packets": float(bwd_pkts),
            "Total Length of Fwd Packets": float(fwd_bytes),
            "Total Length of Bwd Packets": float(bwd_bytes),
            "Flow Packets/s": float(pkt_rate),
            "SYN Flag Count": float(syn),
            "RST Flag Count": float(rst),
            "PSH Flag Count": float(psh),
        }
    )
    metadata: Dict[str, Any] = {
        "flow_id": f"{src_ip}:50000-{dst_ip}:{dst_port}-6#1",
        "src_ip": src_ip,
        "src_port": 50000,
        "dst_ip": dst_ip,
        "dst_port": int(dst_port),
        "protocol": 6,
        "start_ts": float(start_ts),
        "end_ts": float(end_ts),
        "packet_count": int(fwd_pkts + bwd_pkts),
        "termination_reason": "tcp_fin",
        "is_complete": True,
        "is_forced_split": False,
        "session_sequence": 1,
        "starts_mid_session": False,
        "out_of_order_packets": 0,
    }
    return AssembledFlow(features=features, metadata=metadata, packet_telemetry={})


def _to_batch_csv_row(flow: AssembledFlow, ts_field: str = "end_ts") -> Dict[str, Any]:
    ts_str = datetime.fromtimestamp(flow.metadata[ts_field], tz=timezone.utc).strftime("%d/%m/%Y %H:%M:%S")
    f = flow.features
    return {
        "Timestamp": ts_str,
        "Flow Duration": f["Flow Duration"],
        "Total Fwd Packets": f["Total Fwd Packets"],
        "Total Backward Packets": f["Total Backward Packets"],
        "Total Length of Fwd Packets": f["Total Length of Fwd Packets"],
        "Total Length of Bwd Packets": f["Total Length of Bwd Packets"],
        "Flow Packets/s": f["Flow Packets/s"],
        "SYN Flag Count": f["SYN Flag Count"],
        "RST Flag Count": f["RST Flag Count"],
        "PSH Flag Count": f["PSH Flag Count"],
        "Destination Port": int(flow.metadata["dst_port"]),
        "Source IP": flow.metadata["src_ip"],
        "Destination IP": flow.metadata["dst_ip"],
    }


def _pkt(
    ts: float,
    src_ip: str = "192.168.0.109",
    dst_ip: str = "93.184.216.34",
    src_port: int = 51000,
    dst_port: int = 443,
    payload_len: int = 40,
    tcp_flags: int = TCP_SYN,
) -> ParsedPacket:
    return ParsedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=6,
        ip_len=40 + payload_len,
        header_len=40,
        tcp_flags=tcp_flags,
        tcp_window=64240,
        payload_len=payload_len,
        payload_entropy=3.0 if payload_len > 0 else 0.0,
        is_fragment=False,
        is_first_fragment=False,
        l4_header_len=20,
    )


# =============================================================================
# 1. Exact Feature Manifest Ordering
# =============================================================================

def test_exact_29_feature_manifest_order():
    """Verify EXPECTED_FORECASTING_FEATURES matches frozen metadata and ForecastingAggregator exactly."""
    with open(FORECASTING_METADATA_PATH, "r", encoding="utf-8") as f:
        meta = json.load(f)

    expected = meta["feature_names"]
    assert len(expected) == 29
    assert list(EXPECTED_FORECASTING_FEATURES) == expected
    assert list(LiveWindowAggregator.FEATURE_NAMES) == expected
    assert list(ForecastingAggregator.FEATURE_NAMES) == expected


# =============================================================================
# 2. Critical Numerical Parity vs. Batch ForecastingAggregator
# =============================================================================

def test_exact_numerical_parity_with_batch_forecasting_aggregator():
    """Verify all 29 features, lags, deltas, and ordering match ForecastingAggregator identically."""
    base_epoch = 1700000100.0  # 2023-11-14 22:15:00 UTC (exact 60s boundary check via floor)
    w0 = math.floor(base_epoch / 60.0) * 60.0

    # 5 consecutive 60s windows with multiple flows, ports, IPs, flags, and durations
    flows: List[AssembledFlow] = [
        # Window 0 (t=w0)
        _make_assembled_flow(start_ts=w0 + 2, end_ts=w0 + 4, src_ip="10.0.0.1", dst_ip="8.8.8.8", dst_port=53, fwd_pkts=2, bwd_pkts=2, fwd_bytes=120, bwd_bytes=240, syn=0, rst=0, psh=1),
        _make_assembled_flow(start_ts=w0 + 10, end_ts=w0 + 15, src_ip="10.0.0.2", dst_ip="1.1.1.1", dst_port=443, fwd_pkts=6, bwd_pkts=5, fwd_bytes=600, bwd_bytes=1800, syn=2, rst=0, psh=4),
        # Window 1 (t=w0+60)
        _make_assembled_flow(start_ts=w0 + 65, end_ts=w0 + 69, src_ip="10.0.0.1", dst_ip="93.184.216.34", dst_port=80, fwd_pkts=4, bwd_pkts=4, fwd_bytes=350, bwd_bytes=1200, syn=2, rst=1, psh=2),
        # Window 2 (t=w0+120) -> first forecast emitted here!
        _make_assembled_flow(start_ts=w0 + 125, end_ts=w0 + 126, src_ip="10.0.0.3", dst_ip="8.8.8.8", dst_port=22, fwd_pkts=10, bwd_pkts=8, fwd_bytes=900, bwd_bytes=700, syn=3, rst=2, psh=5),
        _make_assembled_flow(start_ts=w0 + 140, end_ts=w0 + 148, src_ip="10.0.0.4", dst_ip="8.8.4.4", dst_port=443, fwd_pkts=3, bwd_pkts=3, fwd_bytes=250, bwd_bytes=300, syn=1, rst=0, psh=2),
        _make_assembled_flow(start_ts=w0 + 150, end_ts=w0 + 152, src_ip="10.0.0.3", dst_ip="1.1.1.1", dst_port=8080, fwd_pkts=5, bwd_pkts=2, fwd_bytes=410, bwd_bytes=180, syn=2, rst=1, psh=1),
        # Window 3 (t=w0+180)
        _make_assembled_flow(start_ts=w0 + 190, end_ts=w0 + 195, src_ip="10.0.0.1", dst_ip="1.1.1.1", dst_port=443, fwd_pkts=7, bwd_pkts=6, fwd_bytes=770, bwd_bytes=2100, syn=2, rst=0, psh=3),
        # Window 4 (t=w0+240)
        _make_assembled_flow(start_ts=w0 + 250, end_ts=w0 + 252, src_ip="10.0.0.5", dst_ip="9.9.9.9", dst_port=8443, fwd_pkts=9, bwd_pkts=4, fwd_bytes=810, bwd_bytes=640, syn=4, rst=2, psh=3),
    ]

    # Run batch ForecastingAggregator on exact equivalent DataFrame
    df = pd.DataFrame([_to_batch_csv_row(fl, ts_field="end_ts") for fl in flows])
    batch_agg = ForecastingAggregator(window_size_seconds=60)
    batch_df, batch_diag = batch_agg.process_dataframe(df)

    # Run streaming LiveWindowAggregator
    live_agg = LiveWindowAggregator(window_size_seconds=60, timestamp_source="end_ts")
    live_results = live_agg.process_stream(flows, flush_at_end=True)

    assert len(live_results) == 5
    assert live_results[0].status == "warming_up"
    assert live_results[0].features is None
    assert live_results[1].status == "warming_up"
    assert live_results[1].features is None

    ready_results = [r for r in live_results if r.status == "ready"]
    assert len(ready_results) == len(batch_df) == 3

    for idx, res in enumerate(ready_results):
        assert res.features is not None
        assert list(res.features.keys()) == list(batch_df.columns) == list(EXPECTED_FORECASTING_FEATURES)
        assert res.window_timestamp == batch_diag["sample_timestamps"][idx]
        for feat_name in EXPECTED_FORECASTING_FEATURES:
            assert res.features[feat_name] == pytest.approx(
                float(batch_df.iloc[idx][feat_name]), rel=1e-12, abs=1e-12
            ), f"Mismatch in window {idx} feature {feat_name}"


# =============================================================================
# 3. Warm-up, Empty Windows, Discontinuity Resets & Capture Failure Policies
# =============================================================================

def test_discontinuous_gap_resets_warmup_and_matches_batch_aggregator():
    """Verify a skipped 60s window resets lag history and prevents forecasting across the gap."""
    w0 = 1700000400.0  # Exact multiple of 60
    assert w0 % 60 == 0

    flows = [
        _make_assembled_flow(start_ts=w0 + 5, end_ts=w0 + 10, dst_port=80),
        _make_assembled_flow(start_ts=w0 + 65, end_ts=w0 + 70, dst_port=443),
        _make_assembled_flow(start_ts=w0 + 125, end_ts=w0 + 130, dst_port=22),  # W2 ready!
        # Gap: w0+180 omitted!
        _make_assembled_flow(start_ts=w0 + 245, end_ts=w0 + 250, dst_port=80),   # W4 gap_reset!
        _make_assembled_flow(start_ts=w0 + 305, end_ts=w0 + 310, dst_port=443),  # W5 warming 2/3
        _make_assembled_flow(start_ts=w0 + 365, end_ts=w0 + 370, dst_port=53),   # W6 ready!
    ]

    df = pd.DataFrame([_to_batch_csv_row(fl) for fl in flows])
    batch_df, batch_diag = ForecastingAggregator(window_size_seconds=60).process_dataframe(df)

    live_agg = LiveWindowAggregator(window_size_seconds=60, empty_window_policy="break_on_empty")
    live_results = live_agg.process_stream(flows, flush_at_end=True)

    statuses = [r.status for r in live_results]
    assert statuses == ["warming_up", "warming_up", "ready", "gap_reset", "warming_up", "ready"]
    assert live_agg.diagnostics.empty_windows_skipped == 1
    assert live_agg.diagnostics.gaps_detected >= 1

    ready = [r for r in live_results if r.status == "ready"]
    assert len(ready) == len(batch_df) == 2
    for idx, res in enumerate(ready):
        assert res.features is not None
        assert res.window_timestamp == batch_diag["sample_timestamps"][idx]
        for col in EXPECTED_FORECASTING_FEATURES:
            assert res.features[col] == pytest.approx(float(batch_df.iloc[idx][col]), rel=1e-12, abs=1e-12)


def test_empty_window_zero_if_healthy_and_capture_failure_reset():
    """Verify optional zero_if_healthy fills bounded quiet windows but breaks on capture failure."""
    w0 = 1700000400.0
    agg = LiveWindowAggregator(
        window_size_seconds=60,
        empty_window_policy="zero_if_healthy",
        max_consecutive_zero_windows=1,
    )

    # Window 0 populated, then advance past empty Window 1 with capture_healthy=True -> zero-filled
    agg.process_flow(_make_assembled_flow(start_ts=w0 + 5, end_ts=w0 + 10))
    # Advance into W2 triggers W0 close + zero-fill W1
    r_w2 = agg.process_flow(_make_assembled_flow(start_ts=w0 + 125, end_ts=w0 + 130))
    assert [r.status for r in r_w2] == ["warming_up", "warming_up"]  # W0, W1(zero)
    assert agg.diagnostics.empty_windows_zero_filled == 1

    # Advancing into W3 closes W2 -> ready (W0, W1(zero), W2)
    r_w3 = agg.advance_to(w0 + 185.0, capture_healthy=True)
    assert len(r_w3) == 1
    assert r_w3[0].status == "ready"
    assert r_w3[0].features is not None
    assert r_w3[0].features["flow_count_lag1"] == 0.0

    # Exceeding max_consecutive_zero_windows breaks lag chain rather than fabricating long outages
    agg.process_flow(_make_assembled_flow(start_ts=w0 + 190, end_ts=w0 + 195))
    agg.advance_to(w0 + 400.0, capture_healthy=True)  # >1 missing step -> breaks!
    assert agg.diagnostics.state == "gap_reset"
    assert agg.status_snapshot()["consecutive_valid_windows"] == 0

    # Explicit capture failure clears history immediately
    agg.reset()
    agg.process_flow(_make_assembled_flow(start_ts=w0 + 5, end_ts=w0 + 10))
    agg.process_flow(_make_assembled_flow(start_ts=w0 + 65, end_ts=w0 + 70))
    agg.record_capture_gap("npcap_adapter_down")
    assert agg.status_snapshot()["consecutive_valid_windows"] == 0
    assert agg.diagnostics.state == "gap_reset"


def test_late_flows_and_advance_to_clock_boundaries():
    """Verify clock-driven advance_to closes elapsed window and late flows drop without mutation."""
    w0 = 1700000400.0
    agg = LiveWindowAggregator(window_size_seconds=60)

    assert agg.process_flow(_make_assembled_flow(start_ts=w0 + 5, end_ts=w0 + 10)) == []
    # Still inside [w0, w0+60) -> advance_to does not close
    assert agg.advance_to(w0 + 59.9) == []

    # Crossing boundary seals W0
    closed = agg.advance_to(w0 + 60.0)
    assert len(closed) == 1
    assert closed[0].window_start_ts == w0

    # Late flow from already-sealed W0 is ignored cleanly
    assert agg.process_flow(_make_assembled_flow(start_ts=w0 + 20, end_ts=w0 + 25)) == []
    assert agg.diagnostics.late_flows_dropped == 1


# =============================================================================
# 4. Validation, Bounded Memory & Zero Raw IP Retention
# =============================================================================

def test_invalid_flow_and_timestamp_rejected_without_mutation():
    """Verify NaN/Inf/negative features and invalid timestamps raise cleanly without state corruption."""
    w0 = 1700000400.0
    agg = LiveWindowAggregator(window_size_seconds=60)
    valid_flow = _make_assembled_flow(start_ts=w0 + 5, end_ts=w0 + 10)
    agg.process_flow(valid_flow)

    bad_nan = _make_assembled_flow(start_ts=w0 + 15, end_ts=w0 + 20)
    bad_nan.features["Flow Packets/s"] = float("nan")

    bad_inf = _make_assembled_flow(start_ts=w0 + 15, end_ts=w0 + 20)
    bad_inf.features["Flow Duration"] = float("inf")

    bad_neg = _make_assembled_flow(start_ts=w0 + 15, end_ts=w0 + 20)
    bad_neg.features["Total Fwd Packets"] = -1.0

    bad_ip = _make_assembled_flow(start_ts=w0 + 15, end_ts=w0 + 20, src_ip="")

    for bad in (bad_nan, bad_inf, bad_neg, bad_ip):
        with pytest.raises(ValueError):
            agg.process_flow(bad)

    with pytest.raises(TypeError):
        agg.process_flow({"features": {}})  # type: ignore[arg-type]

    for bad_ts in (float("nan"), float("inf"), -5.0, True):
        with pytest.raises(ValueError):
            agg.advance_to(bad_ts)  # type: ignore[arg-type]

    assert agg.diagnostics.flows_ingested == 1
    assert agg.diagnostics.current_window_flow_count == 1
    assert agg.diagnostics.flows_invalid_rejected == 5


def test_bounded_memory_and_zero_raw_ip_retention():
    """Verify bounded deque memory across many windows and no raw IPs retained after window close."""
    w0 = 1700000400.0
    agg = LiveWindowAggregator(window_size_seconds=60)

    # Warm up first window
    agg.process_flow(_make_assembled_flow(start_ts=w0 + 1, end_ts=w0 + 2, src_ip="10.99.99.99", dst_ip="8.8.4.4"))

    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        for win_idx in range(1, 26):
            t = w0 + win_idx * 60.0 + 1.0
            for k in range(200):
                fl = _make_assembled_flow(
                    start_ts=t + (k * 0.01),
                    end_ts=t + (k * 0.01) + 0.05,
                    src_ip=f"192.168.{win_idx}.{k % 250}",
                    dst_ip=f"10.10.{win_idx}.{k % 250}",
                    dst_port=1000 + (k % 50),
                )
                results = agg.process_flow(fl)
                for res in results:
                    assert "192.168." not in repr(res)
                    assert "10.10." not in repr(res)
        current_mem, peak_mem = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    flushed = agg.flush()
    assert len(flushed) == 1
    assert len(agg._history) == 3  # Strictly bounded deque(maxlen=3)
    snap = agg.status_snapshot()
    assert "192.168." not in repr(snap)
    assert "10.10." not in repr(snap)
    assert current_mem < 512 * 1024
    assert peak_mem < 1024 * 1024


# =============================================================================
# 5. End-to-End Integration: FlowAssembler -> LiveWindowAggregator -> ForecastingService
# =============================================================================

def test_end_to_end_live_flow_assembler_to_frozen_forecasting_service():
    """Verify FlowAssembler outputs flow cleanly through LiveWindowAggregator into ForecastingService."""
    if not FORECASTING_MODEL_PATH.exists():
        pytest.skip("Frozen forecasting model artifact not present.")

    w0 = 1700000400.0
    pkts: List[ParsedPacket] = []
    # Build complete short TCP flows inside 3 consecutive 60s windows
    for win_idx in range(3):
        t = w0 + (win_idx * 60.0) + 5.0
        sport = 52000 + win_idx
        pkts.extend(
            [
                _pkt(t + 0.00, src_ip="192.168.0.109", dst_ip="93.184.216.34", src_port=sport, dst_port=443, payload_len=0, tcp_flags=TCP_SYN),
                _pkt(t + 0.01, src_ip="93.184.216.34", dst_ip="192.168.0.109", src_port=443, dst_port=sport, payload_len=0, tcp_flags=TCP_SYN | TCP_ACK),
                _pkt(t + 0.02, src_ip="192.168.0.109", dst_ip="93.184.216.34", src_port=sport, dst_port=443, payload_len=64, tcp_flags=TCP_PSH | TCP_ACK),
                _pkt(t + 0.03, src_ip="192.168.0.109", dst_ip="93.184.216.34", src_port=sport, dst_port=443, payload_len=0, tcp_flags=TCP_RST),
            ]
        )

    flow_assembler = FlowAssembler()
    win_agg = LiveWindowAggregator(window_size_seconds=60)
    window_results = []

    for pkt in pkts:
        for finished_flow in flow_assembler.process_packet(pkt):
            window_results.extend(win_agg.process_flow(finished_flow))
    for remaining_flow in flow_assembler.flush():
        window_results.extend(win_agg.process_flow(remaining_flow))
    window_results.extend(win_agg.flush())

    ready = [r for r in window_results if r.status == "ready"]
    assert len(ready) == 1
    assert ready[0].features is not None

    fc_service = ForecastingService(config=Config())
    assert fc_service.is_ready()
    response, status_code = fc_service.forecast_windows({"windows": [ready[0].features]})

    assert status_code == 200
    assert response["status"] == "success"
    assert response["applied_threshold"] == pytest.approx(0.12)
    assert len(response["predictions"]) == 1
    pred = response["predictions"][0]
    assert isinstance(pred["attack_forecast"], bool)
    assert pred["predicted_label"] in (0, 1)
    assert math.isfinite(pred["model_decision_score"])
    assert 0.0 <= pred["model_decision_score"] <= 1.0
