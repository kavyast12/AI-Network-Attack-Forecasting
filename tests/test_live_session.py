"""
Tests for LiveSessionCoordinator and Flask Live Monitoring APIs (Task 5B-3).

Covers all Part E requirements with mocked capture backends (no real attack traffic):
1. Successful mocked capture startup & status snapshot
2. Duplicate start rejection (LiveSessionConflictError / HTTP 409)
3. Safe stop, worker draining, and active flow flushing
4. Packet queue overflow detection and forecasting continuity invalidation
5. Clock-driven idle flow expiration during quiet intervals
6. Live DetectionService integration with finalized 70-feature flows
7. Forecasting warm-up (< 3 windows) -> active (>= 3 consecutive 60s windows)
8. Forecast reset after capture failure or packet loss
9. Capture exception cleanup (threads exit, reader handle closed)
10. Flask API endpoints (/api/live/start, /api/live/stop, /api/live/status) & DB persistence
11. Privacy: zero raw IP addresses or payloads leaked into API responses or SQLite tables
12. Thread hygiene: no duplicate capture or analysis worker threads across lifecycles
"""

import sqlite3
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import dpkt
import pytest

from src.app import create_app
from src.app.services import DetectionService, ForecastingService
from src.config import Config, TestingConfig
from src.database.db import init_db
from src.ingestion.flow_assembler import TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN
from src.ingestion.live_capture import (
    IF_TYPE_IEEE80211,
    InterfaceAccessError,
    InterfaceNotFoundError,
    NpcapLiveReader,
    NpcapNotAvailableError,
    PCAP_IF_RUNNING,
    PCAP_IF_UP,
    PCAP_NEXT_EX_BREAKLOOP,
    PCAP_NEXT_EX_ERROR,
    PCAP_NEXT_EX_PACKET,
    PCAP_NEXT_EX_TIMEOUT,
    RawCapturedFrame,
    RawPcapDevice,
    WindowsAdapterMeta,
)
from src.ingestion.live_session import (
    FORECAST_STATE_ACTIVE,
    FORECAST_STATE_GAP_RESET,
    FORECAST_STATE_UNAVAILABLE,
    FORECAST_STATE_WARMING_UP,
    LiveSessionConflictError,
    LiveSessionCoordinator,
    SESSION_STATE_ERROR,
    SESSION_STATE_IDLE,
    SESSION_STATE_RUNNING,
    SESSION_STATE_STOPPED,
)
from src.ingestion.pcap_parser import DLT_EN10MB


# =============================================================================
# Helpers: Deterministic Mock Backend & Frame Builders
# =============================================================================

WIFI_GUID = "{BBD74FA2-D882-44C9-B77A-10954B0C70BC}"
WIFI_IP = "192.168.0.109"
REMOTE_IP = "93.184.216.34"


def _wifi_devices() -> Tuple[List[RawPcapDevice], Dict[str, WindowsAdapterMeta]]:
    devices = [
        RawPcapDevice(
            name=rf"\Device\NPF_{WIFI_GUID}",
            description="Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter",
            flags=PCAP_IF_UP | PCAP_IF_RUNNING,
            ipv4_addresses=(WIFI_IP,),
            ipv4_subnets=("192.168.0.0/24",),
        )
    ]
    win_meta = {
        WIFI_GUID: WindowsAdapterMeta(
            guid=WIFI_GUID,
            friendly_name="Wi-Fi",
            description="Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter",
            if_type=IF_TYPE_IEEE80211,
            oper_status=1,
        )
    }
    return devices, win_meta


def _eth_tcp_frame(
    *,
    src_ip: bytes = b"\xc0\xa8\x00\x6d",  # 192.168.0.109
    dst_ip: bytes = b"\x5d\xb8\xd8\x22",  # 93.184.216.34
    sport: int = 51000,
    dport: int = 443,
    flags: int = TCP_SYN,
    win: int = 64240,
    payload: bytes = b"",
) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, win=win, data=payload)
    ip = dpkt.ip.IP(p=6, src=src_ip, dst=dst_ip, data=tcp)
    return bytes(dpkt.ethernet.Ethernet(type=0x0800, data=ip))


class ScriptedCaptureBackend:
    """Thread-safe mock Npcap backend supporting scripted bursts, blocking waits, and errors."""

    def __init__(
        self,
        *,
        reads: Optional[List[Tuple[int, Optional[RawCapturedFrame], Optional[str]]]] = None,
        block_after_exhaust: bool = True,
        open_error: Optional[Exception] = None,
        stats_result: Tuple[int, int, int] = (0, 0, 0),
    ):
        self.devices, self.win_meta = _wifi_devices()
        self.reads = list(reads or [])
        self.block_after_exhaust = block_after_exhaust
        self.open_error = open_error
        self.stats_result = stats_result

        self._idx = 0
        self._broken = threading.Event()
        self.closed_handles: List[Any] = []
        self.breakloop_calls = 0

    def get_version(self) -> str:
        return "Npcap version 1.90 (mock)"

    def list_devices(self) -> List[RawPcapDevice]:
        return list(self.devices)

    def list_windows_adapters(self) -> Dict[str, WindowsAdapterMeta]:
        return dict(self.win_meta)

    def open_capture(
        self,
        device_name: str,
        snaplen: int,
        promiscuous: bool,
        timeout_ms: int,
        buffer_size_bytes: int,
        bpf_filter: Optional[str],
    ) -> Tuple[Any, int, List[str]]:
        if self.open_error is not None:
            raise self.open_error
        return f"HANDLE_{device_name}", DLT_EN10MB, []

    def next_packet(self, handle: Any) -> Tuple[int, Optional[RawCapturedFrame], Optional[str]]:
        if self._broken.is_set():
            return PCAP_NEXT_EX_BREAKLOOP, None, None

        if self._idx < len(self.reads):
            item = self.reads[self._idx]
            self._idx += 1
            return item

        if self.block_after_exhaust:
            self._broken.wait(timeout=0.05)
            if self._broken.is_set():
                return PCAP_NEXT_EX_BREAKLOOP, None, None
            return PCAP_NEXT_EX_TIMEOUT, None, None

        self._broken.set()
        return PCAP_NEXT_EX_BREAKLOOP, None, None

    def breakloop(self, handle: Any) -> None:
        self.breakloop_calls += 1
        self._broken.set()

    def get_stats(self, handle: Any) -> Optional[Tuple[int, int, int]]:
        return self.stats_result

    def close_capture(self, handle: Any) -> None:
        self.closed_handles.append(handle)


def _wait_until(predicate, timeout: float = 4.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("Timed out waiting for coordinator condition.")


# =============================================================================
# 1. Lifecycle, Duplicate Start Rejection, Thread Hygiene & Stop/Flush Tests
# =============================================================================

def test_start_duplicate_reject_stop_and_no_duplicate_threads():
    """Verify mocked Wi-Fi startup, duplicate start rejection, clean stop, and zero stray threads."""
    backend = ScriptedCaptureBackend(
        reads=[
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000100.0, _eth_tcp_frame(flags=TCP_SYN)), None),
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000100.1, _eth_tcp_frame(flags=TCP_PSH | TCP_ACK, payload=b"LIVE_DATA_PAYLOAD")), None),
        ],
        block_after_exhaust=True,
        stats_result=(2, 0, 0),
    )
    det_service = DetectionService(config=Config())
    fc_service = ForecastingService(config=Config())
    coord = LiveSessionCoordinator(
        detection_service=det_service,
        forecasting_service=fc_service,
        backend_factory=lambda: backend,
        clock_fn=lambda: 1700000105.0,
        poll_interval_sec=0.02,
        sweep_interval_sec=0.05,
        detection_batch_size=10,
    )

    initial_status = coord.get_status()
    assert initial_status["session_state"] == SESSION_STATE_IDLE

    started = coord.start(interface="Wi-Fi", persist_history=False)
    assert started["session_state"] == SESSION_STATE_RUNNING
    assert started["interface"]["friendly_name"] == "Wi-Fi"
    assert started["forecasting"]["state"] == FORECAST_STATE_WARMING_UP

    # Duplicate start rejected immediately
    with pytest.raises(LiveSessionConflictError):
        coord.start(interface="Wi-Fi", persist_history=False)

    # Exactly one capture thread and one analysis thread exist for this coordinator
    live_threads = [t for t in threading.enumerate() if started["session_id"] in t.name]
    assert len(live_threads) == 2

    _wait_until(lambda: coord.get_status()["counters"]["packets_processed"] >= 2)

    stopped = coord.stop(timeout_sec=3.0)
    assert stopped["was_running"] is True
    assert stopped["session_state"] == SESSION_STATE_STOPPED
    assert stopped["threads"]["capture_alive"] is False
    assert stopped["threads"]["analysis_alive"] is False
    # Unclosed TCP flow was flushed cleanly on stop and scored
    assert stopped["counters"]["flows_completed"] == 1
    assert stopped["counters"]["flows_scored"] == 1
    assert len(backend.closed_handles) == 1

    # Idempotent repeat stop works safely
    second_stop = coord.stop(timeout_sec=1.0)
    assert second_stop["was_running"] is False

    # Confirm worker threads completely terminated
    remaining_threads = [t for t in threading.enumerate() if started["session_id"] in t.name and t.is_alive()]
    assert remaining_threads == []


# =============================================================================
# 2. Queue Overflow & Capture Exception Reset + Cleanup Tests
# =============================================================================

def test_queue_overflow_resets_forecasting_and_remains_visible():
    """Verify bounded queue overflow increments drop counter and invalidates forecasting continuity."""
    burst = [
        (
            PCAP_NEXT_EX_PACKET,
            RawCapturedFrame(1700000100.0 + (i * 0.001), _eth_tcp_frame(sport=40000 + i, flags=TCP_SYN)),
            None,
        )
        for i in range(60)
    ]
    backend = ScriptedCaptureBackend(reads=burst, block_after_exhaust=False)

    class SlowDetectionService(DetectionService):
        def detect_flows(self, payload):
            time.sleep(0.15)
            return super().detect_flows(payload)

    coord = LiveSessionCoordinator(
        detection_service=SlowDetectionService(config=Config()),
        forecasting_service=ForecastingService(config=Config()),
        backend_factory=lambda: backend,
        clock_fn=lambda: 1700000105.0,
        max_queue_size=2,
        detection_batch_size=1,
        poll_interval_sec=0.01,
        sweep_interval_sec=0.05,
    )

    coord.start(interface="Wi-Fi", persist_history=False)
    _wait_until(lambda: coord.get_status()["session_state"] == SESSION_STATE_STOPPED, timeout=5.0)
    final_status = coord.get_status()

    assert final_status["counters"]["packets_captured"] > 2
    assert final_status["counters"]["packets_dropped_queue"] > 0
    assert final_status["counters"]["queue_overflowed"] is True
    assert final_status["forecasting"]["state"] == FORECAST_STATE_GAP_RESET
    assert final_status["forecasting"]["latest_forecast"] is None


def test_capture_error_triggers_gap_reset_and_clean_cleanup():
    """Verify mid-capture Npcap error closes handles, resets forecasting, and avoids crashing."""
    reads = [
        (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000200.0, _eth_tcp_frame(flags=TCP_SYN)), None),
        (PCAP_NEXT_EX_ERROR, None, "Simulated Wi-Fi disconnect"),
    ]
    backend = ScriptedCaptureBackend(reads=reads, block_after_exhaust=False)
    coord = LiveSessionCoordinator(
        detection_service=DetectionService(config=Config()),
        forecasting_service=ForecastingService(config=Config()),
        backend_factory=lambda: backend,
        clock_fn=lambda: 1700000201.0,
        poll_interval_sec=0.02,
        sweep_interval_sec=0.05,
    )

    coord.start(interface="Wi-Fi", persist_history=False)
    _wait_until(lambda: coord.get_status()["session_state"] == SESSION_STATE_ERROR, timeout=3.0)
    status = coord.get_status()

    assert status["session_state"] == SESSION_STATE_ERROR
    assert "Simulated Wi-Fi disconnect" in (status["last_error"] or "")
    assert status["forecasting"]["state"] == FORECAST_STATE_GAP_RESET
    assert status["forecasting"]["latest_forecast"] is None
    assert status["threads"]["capture_alive"] is False
    assert status["threads"]["analysis_alive"] is False
    assert len(backend.closed_handles) == 1


# =============================================================================
# 3. Clock-Driven Expiration, Detection & 3-Window Forecasting Activation
# =============================================================================

def test_clock_driven_idle_expiration_without_additional_packets():
    """Verify idle flows expire via periodic clock-driven sweep even when packets stop arriving."""
    current_clock = [1700000400.0]
    backend = ScriptedCaptureBackend(
        reads=[
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000400.0, _eth_tcp_frame(flags=TCP_SYN)), None),
        ],
        block_after_exhaust=True,
    )
    coord = LiveSessionCoordinator(
        detection_service=DetectionService(config=Config()),
        forecasting_service=ForecastingService(config=Config()),
        backend_factory=lambda: backend,
        clock_fn=lambda: current_clock[0],
        poll_interval_sec=0.02,
        sweep_interval_sec=0.03,
        flow_idle_timeout_sec=10.0,
        detection_batch_size=1,
    )

    coord.start(interface="Wi-Fi", persist_history=False)
    _wait_until(lambda: coord.get_status()["counters"]["packets_processed"] == 1)
    assert coord.get_status()["counters"]["flows_completed"] == 0

    # Advance synthetic clock beyond 10s idle timeout with NO new packets arriving
    current_clock[0] = 1700000415.0
    _wait_until(lambda: coord.get_status()["counters"]["flows_scored"] == 1, timeout=3.0)

    mid_status = coord.get_status()
    assert mid_status["session_state"] == SESSION_STATE_RUNNING
    assert mid_status["counters"]["flows_scored"] == 1
    assert mid_status["detection"]["assembler_diagnostics"]["flows_closed_idle_timeout"] == 1
    coord.stop()


def test_forecasting_warmup_and_activation_across_three_windows():
    """Verify forecasting remains in warming_up for < 3 windows and becomes active on window 3."""
    w0 = 1700000400.0  # Exact multiple of 60
    clock_now = [w0 + 5.0]
    reads = []

    # 3 consecutive 60s windows, each with complete SYN -> SYN-ACK -> PSH/ACK -> FIN/ACK -> FIN/ACK -> ACK
    for win_idx in range(3):
        t = w0 + (win_idx * 60.0) + 5.0
        sport = 55000 + win_idx
        reads.extend([
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(t + 0.00, _eth_tcp_frame(sport=sport, flags=TCP_SYN)), None),
            (
                PCAP_NEXT_EX_PACKET,
                RawCapturedFrame(
                    t + 0.01,
                    _eth_tcp_frame(src_ip=b"\x5d\xb8\xd8\x22", dst_ip=b"\xc0\xa8\x00\x6d", sport=443, dport=sport, flags=TCP_SYN | TCP_ACK),
                ),
                None,
            ),
            (
                PCAP_NEXT_EX_PACKET,
                RawCapturedFrame(
                    t + 0.02,
                    _eth_tcp_frame(sport=sport, flags=TCP_PSH | TCP_ACK, payload=b"SECRET_WIFI_APP_PAYLOAD"),
                ),
                None,
            ),
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(t + 0.03, _eth_tcp_frame(sport=sport, flags=TCP_FIN | TCP_ACK)), None),
            (
                PCAP_NEXT_EX_PACKET,
                RawCapturedFrame(
                    t + 0.04,
                    _eth_tcp_frame(src_ip=b"\x5d\xb8\xd8\x22", dst_ip=b"\xc0\xa8\x00\x6d", sport=443, dport=sport, flags=TCP_FIN | TCP_ACK),
                ),
                None,
            ),
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(t + 0.05, _eth_tcp_frame(sport=sport, flags=TCP_ACK)), None),
        ])

    backend = ScriptedCaptureBackend(reads=reads, block_after_exhaust=False)
    det_service = DetectionService(config=Config())
    fc_service = ForecastingService(config=Config())

    # Use temporary SQLite DB initialized with full schema to test Part C persistence safely
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp_db:
        tmp_db_path = tmp_db.name
    init_db(tmp_db_path)

    coord = LiveSessionCoordinator(
        detection_service=det_service,
        forecasting_service=fc_service,
        db_path=tmp_db_path,
        backend_factory=lambda: backend,
        clock_fn=lambda: clock_now[0],
        poll_interval_sec=0.02,
        sweep_interval_sec=0.05,
        detection_batch_size=1,
    )

    try:
        coord.start(interface="Wi-Fi", persist_history=True)
        _wait_until(lambda: coord.get_status()["session_state"] == SESSION_STATE_STOPPED, timeout=5.0)
        status = coord.get_status()

        assert status["counters"]["packets_captured"] == 18
        assert status["counters"]["flows_completed"] == 3
        assert status["counters"]["flows_scored"] == 3
        assert status["forecasting"]["state"] == FORECAST_STATE_ACTIVE
        assert status["forecasting"]["windows_evaluated"] == 1
        assert status["forecasting"]["applied_threshold"] == pytest.approx(0.12)
        assert status["forecasting"]["latest_forecast"] is not None
        assert 0.0 <= status["forecasting"]["latest_forecast"]["model_decision_score"] <= 1.0

        # Persistence verified cleanly
        assert status["persistence"]["detection_saved"] is True
        assert status["persistence"]["forecasting_saved"] is True

        # Strict privacy: zero raw IPs or payload strings in API status or SQLite tables
        status_text = repr(status)
        assert WIFI_IP not in status_text
        assert REMOTE_IP not in status_text
        assert "SECRET_WIFI_APP_PAYLOAD" not in status_text

        conn = sqlite3.connect(tmp_db_path)
        try:
            det_rows = conn.execute("SELECT * FROM detection_history").fetchall()
            fc_rows = conn.execute("SELECT * FROM forecasting_history").fetchall()
            assert len(det_rows) == 1
            assert len(fc_rows) == 1
            for table in ("detection_history", "detection_threat_records", "forecasting_history", "forecasting_window_records", "system_alerts"):
                dump = repr(conn.execute(f"SELECT * FROM {table}").fetchall())
                assert WIFI_IP not in dump
                assert REMOTE_IP not in dump
                assert "SECRET_WIFI" not in dump
        finally:
            conn.close()
    finally:
        for suffix in ("", "-wal", "-shm"):
            p = f"{tmp_db_path}{suffix}"
            try:
                import os
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass


# =============================================================================
# 4. Flask Live API Endpoints & Database Failure Resilience Tests
# =============================================================================

def test_flask_live_api_endpoints_and_error_codes():
    """Verify /api/live/start, /api/live/status, /api/live/stop and HTTP error contracts."""
    backend = ScriptedCaptureBackend(
        reads=[
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000100.0, _eth_tcp_frame(flags=TCP_SYN, payload=b"API_PAYLOAD_SECRET")), None),
        ],
        block_after_exhaust=True,
    )
    det_service = DetectionService(config=Config())
    fc_service = ForecastingService(config=Config())
    coord = LiveSessionCoordinator(
        detection_service=det_service,
        forecasting_service=fc_service,
        db_path="Z:/nonexistent_dir_for_failure_test/bad.db",  # Must NOT crash capture/stop
        backend_factory=lambda: backend,
        poll_interval_sec=0.02,
        sweep_interval_sec=0.05,
    )
    app = create_app(
        TestingConfig,
        detection_service=det_service,
        forecasting_service=fc_service,
        live_session_coordinator=coord,
    )
    assert app.live_session_coordinator is coord
    client = app.test_client()

    # 1. Initial idle status
    res_status = client.get("/api/live/status")
    assert res_status.status_code == 200
    assert res_status.get_json()["session_state"] == SESSION_STATE_IDLE

    # 2. Invalid parameters rejected with HTTP 400
    assert client.post("/api/live/start", json={"interface": "   "}).status_code == 400
    assert client.post("/api/live/start", json={"promiscuous": "yes"}).status_code == 400
    assert client.post("/api/live/start", data="not-json", content_type="application/json").status_code == 400

    # 3. Start succeeds with HTTP 200
    res_start = client.post("/api/live/start", json={"interface": "Wi-Fi", "persist_history": True})
    assert res_start.status_code == 200
    start_data = res_start.get_json()
    assert start_data["session_state"] == SESSION_STATE_RUNNING

    # 4. Duplicate start rejected with HTTP 409
    res_dup = client.post("/api/live/start", json={"interface": "Wi-Fi"})
    assert res_dup.status_code == 409
    assert res_dup.get_json()["error_type"] == "SessionAlreadyRunning"

    _wait_until(lambda: coord.get_status()["counters"]["packets_processed"] >= 1)

    # 5. Status reflects active traffic without leaking IPs or payloads
    live_status = client.get("/api/live/status").get_json()
    assert live_status["counters"]["packets_processed"] == 1
    assert WIFI_IP not in repr(live_status)
    assert REMOTE_IP not in repr(live_status)
    assert "API_PAYLOAD_SECRET" not in repr(live_status)

    # 6. Stop succeeds cleanly even when DB path fails; capture & threads clean up safely
    res_stop = client.post("/api/live/stop", json={"timeout_sec": 3.0})
    assert res_stop.status_code == 200
    stop_data = res_stop.get_json()
    assert stop_data["session_state"] == SESSION_STATE_STOPPED
    assert stop_data["was_running"] is True
    assert stop_data["counters"]["flows_completed"] == 1
    assert stop_data["persistence"]["detection_saved"] is False
    assert len(stop_data["persistence"]["warnings"]) >= 1

    # 7. Invalid stop timeout rejected cleanly
    assert client.post("/api/live/stop", json={"timeout_sec": -1}).status_code == 400


@pytest.mark.parametrize(
    "exc, expected_status, expected_type",
    [
        (InterfaceNotFoundError("No Wi-Fi"), 404, "InterfaceNotFound"),
        (InterfaceAccessError("Permission denied"), 403, "InterfaceAccessDenied"),
        (NpcapNotAvailableError("Npcap missing"), 503, "NpcapUnavailable"),
    ],
)
def test_flask_live_start_maps_capture_exceptions_to_http_codes(exc, expected_status, expected_type):
    """Verify missing adapter, permission error, and missing Npcap map to proper HTTP codes."""
    def failing_reader(**kwargs):
        raise exc

    coord = LiveSessionCoordinator(reader_factory=failing_reader)
    app = create_app(TestingConfig, live_session_coordinator=coord)
    client = app.test_client()

    res = client.post("/api/live/start", json={"interface": "Wi-Fi"})
    assert res.status_code == expected_status
    assert res.get_json()["error_type"] == expected_type


def test_app_factory_initializes_unavailable_forecast_state_when_models_unloaded():
    """Verify default TestingConfig app wires one LiveSessionCoordinator cleanly."""
    app = create_app(TestingConfig)
    assert hasattr(app, "live_session_coordinator")
    client = app.test_client()
    status = client.get("/api/live/status").get_json()
    assert status["forecasting"]["state"] == FORECAST_STATE_UNAVAILABLE

    # Verify Overview dashboard renders live monitoring controls and panels cleanly
    home_resp = client.get("/")
    assert home_resp.status_code == 200
    html = home_resp.get_data(as_text=True)
    for required_id in (
        'id="live-start-btn"',
        'id="live-stop-btn"',
        'id="live-state-badge"',
        'id="live-packets-captured"',
        'id="live-det-recent-list"',
        'id="live-fc-state-badge"',
        'id="live-fc-warmup-count"',
        'id="live-alerts-feed"',
    ):
        assert required_id in html
