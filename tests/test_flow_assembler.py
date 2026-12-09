"""
Unit and Compatibility Test Suite for FlowAssembler (Phase 1, Task 3).

Covers:
- Exact 70-feature manifest compliance and ordering against detection_features.json
- Bidirectional 5-tuple canonicalization and first-packet forward direction assignment
- TCP 3-way handshake, all 8 TCP flag counts, Init_Win_bytes, and act_data_pkt_fwd
- UDP (8-byte header, -1 window) and ICMP (0-port, 0-header) processing
- Clean N-packet payload-length math and Welford sample variance/std accuracy
- Exact l4_header_len handling (including IPv4 with options via PcapStreamReader)
- Active/Idle 5-second segmentation distinct from flow expiration
- Single-packet and zero-duration flows (no division by zero, NaN, or inf)
- Bidirectional FIN and RST TCP terminations vs single-FIN persistence
- Idle (120s) and Active (600s) timeout splitting and session_sequence tracking
- Out-of-order / non-monotonic timestamp clamping without negative intervals
- Zero-loss bounded LRU eviction (emits evicted partial flows unscored -> scored)
- EOF flushing and streaming generator operation
- Privacy guarantee: zero raw payload retention
- Backward compatibility of 14-arg positional ParsedPacket construction
- End-to-end compatibility with frozen DetectionPredictor and DetectionService.detect_flows()
"""

import io
import json
import math
import statistics
import struct
from pathlib import Path

import dpkt
import pandas as pd
import pytest

from src.ingestion.flow_assembler import (
    EXPECTED_FEATURE_NAMES,
    AssemblerDiagnostics,
    AssembledFlow,
    FlowAssembler,
    FlowState,
    OnlineStats,
    TCP_ACK,
    TCP_CWR,
    TCP_ECE,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
    build_canonical_key,
)
from src.ingestion.pcap_parser import PcapStreamReader, ParsedPacket
from src.models.predict import DetectionPredictor
from src.app.services import DetectionService


FEATURES_MANIFEST_PATH = Path("models/saved_models/detection/detection_features.json")
DETECTION_MODEL_PATH = Path("models/saved_models/detection/detection_random_forest.joblib")
DETECTION_ENCODER_PATH = Path("models/saved_models/detection/detection_label_encoder.joblib")
DETECTION_IMPUTER_PATH = Path("models/saved_models/detection/detection_imputer.joblib")
DETECTION_METADATA_PATH = Path("models/saved_models/detection/detection_model_metadata.json")


def _pkt(
    ts: float,
    src_ip: str = "192.168.1.10",
    dst_ip: str = "10.0.0.1",
    src_port: int = 50000,
    dst_port: int = 80,
    protocol: int = 6,
    payload_len: int = 0,
    l4_header_len: int = 20,
    ip_header_len: int = 20,
    tcp_flags: int = 0,
    tcp_window: int = 64240,
    payload_entropy: float = 0.0,
    is_fragment: bool = False,
    is_first_fragment: bool = False,
) -> ParsedPacket:
    header_len = ip_header_len + (8 if protocol == 1 else l4_header_len)
    ip_len = header_len + payload_len
    return ParsedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        ip_len=ip_len,
        header_len=header_len,
        tcp_flags=tcp_flags,
        tcp_window=tcp_window if protocol == 6 else -1,
        payload_len=payload_len,
        payload_entropy=payload_entropy,
        is_fragment=is_fragment,
        is_first_fragment=is_first_fragment,
        l4_header_len=l4_header_len,
    )


# =============================================================================
# 1. Manifest & Backward Compatibility Tests
# =============================================================================

def test_exact_70_feature_manifest_order():
    """Verify FlowAssembler output keys match detection_features.json in exact index order."""
    with open(FEATURES_MANIFEST_PATH, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    expected = manifest["features"]
    assert len(expected) == 70
    assert list(EXPECTED_FEATURE_NAMES) == expected

    assembler = FlowAssembler()
    flows = list(assembler.process_stream([_pkt(1000.0, tcp_flags=TCP_SYN)]))
    assert len(flows) == 1
    assert list(flows[0].features.keys()) == expected


def test_parsed_packet_positional_backward_compatibility():
    """Verify legacy 14-argument positional ParsedPacket construction still works cleanly."""
    legacy_pkt = ParsedPacket(
        1700000000.0,
        "192.168.1.5",
        "8.8.8.8",
        55555,
        443,
        6,
        140,
        40,  # 20 IP + 20 TCP
        TCP_PSH | TCP_ACK,
        32768,
        100,
        4.2,
        False,
        False,
    )
    assert legacy_pkt.l4_header_len == 0

    assembler = FlowAssembler()
    flows = list(assembler.process_stream([legacy_pkt]))
    assert len(flows) == 1
    # Legacy fallback extracts 40 - 20 = 20 bytes for TCP L4 header
    assert flows[0].features["Fwd Header Length"] == 20.0
    assert flows[0].features["min_seg_size_forward"] == 20.0


# =============================================================================
# 2. Core Math, Welford Variance, TCP Handshake & Directionality
# =============================================================================

def test_online_stats_welford_accuracy():
    """Verify OnlineStats matches exact Python sample mean, variance, and std."""
    samples = [10.0, 25.0, 40.0, 100.0, 15.0, 0.0]
    stats = OnlineStats()
    for s in samples:
        stats.update(s)

    assert stats.count == len(samples)
    assert stats.total == pytest.approx(sum(samples))
    assert stats.min_val == min(samples)
    assert stats.max_val == max(samples)
    assert stats.mean == pytest.approx(statistics.mean(samples))
    assert stats.variance == pytest.approx(statistics.variance(samples))
    assert stats.std == pytest.approx(statistics.stdev(samples))


def test_tcp_handshake_direction_lengths_flags_and_iat():
    """Verify bidirectional TCP session math: direction, flags, lengths, headers, and IATs."""
    # Forward: 192.168.1.10:50000 -> 10.0.0.1:443
    # Reverse: 10.0.0.1:443 -> 192.168.1.10:50000
    pkts = [
        # t=0.000s: Fwd SYN (0 payload, 32B TCP hdr, win=64240)
        _pkt(100.000, src_port=50000, dst_port=443, payload_len=0, l4_header_len=32, tcp_flags=TCP_SYN, tcp_window=64240, payload_entropy=0.0),
        # t=0.010s: Bwd SYN-ACK (0 payload, 32B TCP hdr, win=29200)
        _pkt(100.010, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=443, dst_port=50000, payload_len=0, l4_header_len=32, tcp_flags=TCP_SYN | TCP_ACK, tcp_window=29200, payload_entropy=0.0),
        # t=0.020s: Fwd ACK (0 payload, 20B TCP hdr)
        _pkt(100.020, src_port=50000, dst_port=443, payload_len=0, l4_header_len=20, tcp_flags=TCP_ACK, tcp_window=64240, payload_entropy=0.0),
        # t=0.050s: Fwd PSH-ACK HTTP GET (120B payload, 20B TCP hdr)
        _pkt(100.050, src_port=50000, dst_port=443, payload_len=120, l4_header_len=20, tcp_flags=TCP_PSH | TCP_ACK | TCP_ECE, tcp_window=64240, payload_entropy=4.5),
        # t=0.100s: Bwd PSH-ACK Response (480B payload, 20B TCP hdr)
        _pkt(100.100, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=443, dst_port=50000, payload_len=480, l4_header_len=20, tcp_flags=TCP_PSH | TCP_ACK | TCP_URG | TCP_CWR, tcp_window=29200, payload_entropy=6.5),
    ]

    assembler = FlowAssembler()
    flows = list(assembler.process_stream(pkts))
    assert len(flows) == 1
    flow = flows[0]
    f = flow.features

    assert f["Destination Port"] == 443.0
    assert f["Flow Duration"] == pytest.approx(100_000.0)  # 0.1s in us
    assert f["Total Fwd Packets"] == 3.0
    assert f["Total Backward Packets"] == 2.0
    assert f["Total Length of Fwd Packets"] == 120.0
    assert f["Total Length of Bwd Packets"] == 480.0

    # Fwd payload lengths = [0, 0, 120]
    assert f["Fwd Packet Length Min"] == 0.0
    assert f["Fwd Packet Length Max"] == 120.0
    assert f["Fwd Packet Length Mean"] == pytest.approx(40.0)
    assert f["Fwd Packet Length Std"] == pytest.approx(statistics.stdev([0, 0, 120]))

    # Bwd payload lengths = [0, 480]
    assert f["Bwd Packet Length Min"] == 0.0
    assert f["Bwd Packet Length Max"] == 480.0
    assert f["Bwd Packet Length Mean"] == pytest.approx(240.0)
    assert f["Bwd Packet Length Std"] == pytest.approx(statistics.stdev([0, 480]))

    # Clean N-packet global length stats = [0, 0, 0, 120, 480]
    all_lens = [0, 0, 0, 120, 480]
    assert f["Min Packet Length"] == 0.0
    assert f["Max Packet Length"] == 480.0
    assert f["Packet Length Mean"] == pytest.approx(120.0)
    assert f["Packet Length Std"] == pytest.approx(statistics.stdev(all_lens))
    assert f["Packet Length Variance"] == pytest.approx(statistics.variance(all_lens))
    assert f["Average Packet Size"] == pytest.approx(600.0 / 5.0)
    assert f["Avg Fwd Segment Size"] == pytest.approx(40.0)
    assert f["Avg Bwd Segment Size"] == pytest.approx(240.0)

    # Rates (600 bytes / 0.1s = 6000 B/s, 5 pkts / 0.1s = 50 pkt/s)
    assert f["Flow Bytes/s"] == pytest.approx(6000.0)
    assert f["Flow Packets/s"] == pytest.approx(50.0)
    assert f["Fwd Packets/s"] == pytest.approx(30.0)
    assert f["Bwd Packets/s"] == pytest.approx(20.0)

    # IATs in us: flow = [10k, 10k, 30k, 50k]
    flow_iats = [10_000.0, 10_000.0, 30_000.0, 50_000.0]
    assert f["Flow IAT Mean"] == pytest.approx(statistics.mean(flow_iats))
    assert f["Flow IAT Std"] == pytest.approx(statistics.stdev(flow_iats))
    assert f["Flow IAT Max"] == pytest.approx(50_000.0)
    assert f["Flow IAT Min"] == pytest.approx(10_000.0)

    # Fwd IATs: [20k, 30k]
    assert f["Fwd IAT Total"] == pytest.approx(50_000.0)
    assert f["Fwd IAT Mean"] == pytest.approx(25_000.0)
    assert f["Fwd IAT Std"] == pytest.approx(statistics.stdev([20_000.0, 30_000.0]))

    # Bwd IATs: [90k]
    assert f["Bwd IAT Total"] == pytest.approx(90_000.0)
    assert f["Bwd IAT Mean"] == pytest.approx(90_000.0)
    assert f["Bwd IAT Std"] == 0.0

    # Headers & Segment sizing
    assert f["Fwd Header Length"] == 72.0   # 32 + 20 + 20
    assert f["Fwd Header Length.1"] == 72.0
    assert f["Bwd Header Length"] == 52.0   # 32 + 20
    assert f["min_seg_size_forward"] == 20.0

    # Flags & Windows
    assert f["SYN Flag Count"] == 2.0
    assert f["ACK Flag Count"] == 4.0
    assert f["PSH Flag Count"] == 2.0
    assert f["Fwd PSH Flags"] == 1.0
    assert f["URG Flag Count"] == 1.0
    assert f["Fwd URG Flags"] == 0.0
    assert f["CWE Flag Count"] == 1.0
    assert f["ECE Flag Count"] == 1.0
    assert f["Init_Win_bytes_forward"] == 64240.0
    assert f["Init_Win_bytes_backward"] == 29200.0
    assert f["act_data_pkt_fwd"] == 1.0

    # Down/Up integer floor ratio (2 // 3 = 0) & Subflow copies
    assert f["Down/Up Ratio"] == 0.0
    assert f["Subflow Fwd Packets"] == 3.0
    assert f["Subflow Fwd Bytes"] == 120.0
    assert f["Subflow Bwd Packets"] == 2.0
    assert f["Subflow Bwd Bytes"] == 480.0

    assert flow.metadata["starts_mid_session"] is False
    assert flow.metadata["termination_reason"] == "eof"


# =============================================================================
# 3. UDP, ICMP, IPv4 Options & Single-Packet Zero-Duration Flows
# =============================================================================

def test_udp_and_icmp_flows():
    """Verify UDP (8B header, -1 window) and ICMP (0 ports, 0 header) calculations."""
    udp_pkts = [
        _pkt(10.000, src_port=53100, dst_port=53, protocol=17, payload_len=40, l4_header_len=8),
        _pkt(10.025, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=53, dst_port=53100, protocol=17, payload_len=120, l4_header_len=8),
    ]
    icmp_pkts = [
        _pkt(20.000, src_port=0, dst_port=0, protocol=1, payload_len=32, l4_header_len=0),
        _pkt(20.005, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=0, dst_port=0, protocol=1, payload_len=32, l4_header_len=0),
    ]

    assembler = FlowAssembler()
    flows = list(assembler.process_stream(udp_pkts + icmp_pkts))
    assert len(flows) == 2

    udp_flow, icmp_flow = flows[0], flows[1]
    assert udp_flow.features["Destination Port"] == 53.0
    assert udp_flow.features["Fwd Header Length"] == 8.0
    assert udp_flow.features["Bwd Header Length"] == 8.0
    assert udp_flow.features["min_seg_size_forward"] == 8.0
    assert udp_flow.features["Init_Win_bytes_forward"] == -1.0
    assert udp_flow.features["Init_Win_bytes_backward"] == -1.0
    assert udp_flow.features["SYN Flag Count"] == 0.0
    assert udp_flow.features["Down/Up Ratio"] == 1.0  # 1 // 1 = 1

    assert icmp_flow.features["Destination Port"] == 0.0
    assert icmp_flow.features["Fwd Header Length"] == 0.0
    assert icmp_flow.features["Bwd Header Length"] == 0.0
    assert icmp_flow.features["min_seg_size_forward"] == 0.0
    assert icmp_flow.features["Init_Win_bytes_forward"] == -1.0


def test_ipv4_options_exact_l4_header_len_via_pcap_parser():
    """Verify PcapStreamReader separates IP options (IHL=24) from TCP header (20B)."""
    # Construct IPv4 packet with 4 bytes of IP options (IHL=6 -> 24 bytes) + 20B TCP
    tcp = bytes(dpkt.tcp.TCP(sport=12345, dport=80, flags=TCP_SYN, win=8192, data=b"HI"))
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s4s",
        0x46,  # Version=4, IHL=6 (24 bytes)
        0,
        24 + len(tcp),
        1,
        0,
        64,
        6,
        0,
        b"\xc0\xa8\x01\x01",
        b"\x0a\x00\x00\x01",
        b"\x01\x01\x01\x01",  # 4-byte IP NOP options
    )
    eth = b"\x00" * 12 + b"\x08\x00" + ip_hdr + tcp
    pcap_buf = io.BytesIO()
    writer = dpkt.pcap.Writer(pcap_buf)
    writer.writepkt(eth, ts=1700000000.0)
    pcap_buf.seek(0)

    with PcapStreamReader(pcap_buf) as reader:
        pkts = list(reader.read_packets())
    assert len(pkts) == 1
    assert pkts[0].header_len == 44
    assert pkts[0].l4_header_len == 20

    assembler = FlowAssembler()
    flows = list(assembler.process_stream(pkts))
    assert flows[0].features["Fwd Header Length"] == 20.0
    assert flows[0].features["min_seg_size_forward"] == 20.0


def test_single_packet_zero_duration_flow():
    """Verify single-packet probe produces 0.0 rates with zero NaN or inf values."""
    assembler = FlowAssembler()
    flows = list(assembler.process_stream([_pkt(500.0, payload_len=64, tcp_flags=TCP_SYN)]))
    assert len(flows) == 1
    f = flows[0].features

    assert f["Flow Duration"] == 0.0
    assert f["Flow Bytes/s"] == 0.0
    assert f["Flow Packets/s"] == 0.0
    assert f["Fwd Packets/s"] == 0.0
    assert f["Bwd Packets/s"] == 0.0
    assert f["Down/Up Ratio"] == 0.0
    assert all(math.isfinite(v) for v in f.values())


# =============================================================================
# 4. Active/Idle Segmentation, TCP Teardown, Timeouts & Out-of-Order
# =============================================================================

def test_active_and_idle_5s_segmentation():
    """Verify 5.0s Active/Idle segmentation records bursts without closing the flow."""
    # Burst 1: 0.0s .. 1.0s (Active = 1.0s = 1,000,000 us)
    # Idle 1: 1.0s .. 11.0s (Idle = 10.0s = 10,000,000 us)
    # Single packet at 11.0s followed by Idle 2: 11.0s .. 31.0s (Idle = 20.0s = 20,000,000 us; zero active burst)
    pkts = [
        _pkt(1000.0, payload_len=10, tcp_flags=TCP_SYN),
        _pkt(1001.0, payload_len=20, tcp_flags=TCP_ACK),
        _pkt(1011.0, payload_len=30, tcp_flags=TCP_ACK),
        _pkt(1031.0, payload_len=40, tcp_flags=TCP_ACK),
    ]

    assembler = FlowAssembler(idle_timeout_sec=120.0, activity_timeout_sec=5.0)
    flows = list(assembler.process_stream(pkts))
    assert len(flows) == 1  # Flow remained open across 10s and 20s idle gaps
    f = flows[0].features

    assert f["Active Mean"] == pytest.approx(1_000_000.0)
    assert f["Active Max"] == pytest.approx(1_000_000.0)
    assert f["Active Min"] == pytest.approx(1_000_000.0)
    assert f["Active Std"] == 0.0

    assert f["Idle Mean"] == pytest.approx(15_000_000.0)
    assert f["Idle Min"] == pytest.approx(10_000_000.0)
    assert f["Idle Max"] == pytest.approx(20_000_000.0)
    assert f["Idle Std"] == pytest.approx(statistics.stdev([10_000_000.0, 20_000_000.0]))


def test_tcp_fin_and_rst_terminations():
    """Verify single FIN stays open, 4-way FIN+ACK+FIN+ACK+ACK closes cleanly, and RST closes immediately."""
    assembler = FlowAssembler()

    # Single FIN should NOT finalize flow yet
    assert assembler.process_packet(_pkt(1.0, tcp_flags=TCP_SYN)) == []
    assert assembler.process_packet(_pkt(1.1, tcp_flags=TCP_FIN | TCP_ACK)) == []

    # Reverse FIN transitions to pending-close (waits for final ACK without leaking phantom flow)
    assert assembler.process_packet(
        _pkt(1.2, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK)
    ) == []

    # Final ACK completes 4-way teardown and emits the single complete flow
    closed_fin = assembler.process_packet(_pkt(1.3, tcp_flags=TCP_ACK))
    assert len(closed_fin) == 1
    assert closed_fin[0].metadata["termination_reason"] == "tcp_fin"
    assert closed_fin[0].metadata["is_complete"] is True
    assert closed_fin[0].metadata["session_sequence"] == 1
    assert closed_fin[0].metadata["packet_count"] == 4
    assert assembler.flush() == []  # No phantom leftover flow

    # RST closes immediately as tcp_rst
    assert assembler.process_packet(_pkt(2.0, tcp_flags=TCP_SYN)) == []
    closed_rst = assembler.process_packet(_pkt(2.1, tcp_flags=TCP_RST))
    assert len(closed_rst) == 1
    assert closed_rst[0].metadata["termination_reason"] == "tcp_rst"
    assert closed_rst[0].metadata["is_complete"] is True
    assert closed_rst[0].metadata["session_sequence"] == 2


def test_tcp_4way_teardown_variants_and_fin_linger():
    """Verify full 4-way teardown, repeated FIN/ACK, missing final ACK linger, and pending-FIN at EOF."""
    # 1. Repeated FIN and ACK during teardown stay in a single flow
    assembler = FlowAssembler(fin_linger_sec=5.0)
    pkts_repeat = [
        _pkt(10.0, tcp_flags=TCP_SYN),
        _pkt(10.1, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_SYN | TCP_ACK),
        _pkt(10.2, tcp_flags=TCP_ACK),
        _pkt(10.3, tcp_flags=TCP_FIN | TCP_ACK),
        _pkt(10.4, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_ACK),
        _pkt(10.5, tcp_flags=TCP_FIN | TCP_ACK),  # Repeated initiator FIN before responder FIN
        _pkt(10.6, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK),
        _pkt(10.7, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK),  # Repeated responder FIN while pending
        _pkt(10.8, tcp_flags=TCP_ACK),  # Final ACK closes flow
    ]
    emitted_all = list(assembler.process_stream(pkts_repeat))
    assert len(emitted_all) == 1
    assert emitted_all[0].metadata["termination_reason"] == "tcp_fin"
    assert emitted_all[0].metadata["packet_count"] == len(pkts_repeat)
    assert emitted_all[0].features["FIN Flag Count"] == 4.0

    # 2. Missing final ACK expires cleanly via bounded FIN linger
    assembler_linger = FlowAssembler(fin_linger_sec=5.0, idle_timeout_sec=120.0)
    assert assembler_linger.process_packet(_pkt(20.0, tcp_flags=TCP_SYN)) == []
    assert assembler_linger.process_packet(_pkt(20.1, tcp_flags=TCP_FIN | TCP_ACK)) == []
    assert assembler_linger.process_packet(
        _pkt(20.2, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK)
    ) == []
    # Another flow at t=26.0 (> 20.2 + 5.0 linger, well under 120s idle) triggers bounded FIN close
    closed_by_linger = assembler_linger.process_packet(_pkt(26.0, dst_port=9999, tcp_flags=TCP_SYN))
    assert len(closed_by_linger) == 1
    assert closed_by_linger[0].metadata["termination_reason"] == "tcp_fin"
    assert closed_by_linger[0].metadata["packet_count"] == 3
    assert len(assembler_linger.flush()) == 1  # Only dst_port=9999 remains

    # 3. EOF while FIN close is pending emits once with zero duplicate loss
    assembler_eof = FlowAssembler(fin_linger_sec=5.0)
    emitted_eof = list(assembler_eof.process_stream([
        _pkt(30.0, tcp_flags=TCP_SYN),
        _pkt(30.1, tcp_flags=TCP_FIN | TCP_ACK),
        _pkt(30.2, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK),
    ]))
    assert len(emitted_eof) == 1
    assert emitted_eof[0].metadata["termination_reason"] == "eof"
    assert emitted_eof[0].metadata["packet_count"] == 3
    assert len(assembler_eof._fin_pending_keys) == 0


def test_tcp_simultaneous_close_tail_ack_absorption():
    """Verify simultaneous TCP close absorbs delayed final ACK without creating phantom flow."""
    assembler = FlowAssembler(fin_linger_sec=5.0, close_tail_sec=5.0)
    pkts = [
        _pkt(100.0, tcp_flags=TCP_SYN),
        _pkt(100.1, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_SYN | TCP_ACK),
        _pkt(100.2, tcp_flags=TCP_ACK),
        # Simultaneous FIN from both sides
        _pkt(100.5, tcp_flags=TCP_FIN | TCP_ACK),
        _pkt(100.51, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK),
        # First final ACK closes flow immediately
        _pkt(100.6, tcp_flags=TCP_ACK),
        # Second delayed final ACK from simultaneous close arrives 10ms later
        _pkt(100.61, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_ACK),
    ]

    emitted = list(assembler.process_stream(pkts))
    assert len(emitted) == 1
    assert emitted[0].metadata["termination_reason"] == "tcp_fin"
    assert emitted[0].metadata["packet_count"] == 6
    assert assembler.diagnostics.close_tail_packets_absorbed == 1
    assert assembler.diagnostics.total_flows_emitted == 1
    assert assembler.diagnostics.total_packets_processed == 7


def test_tcp_close_tail_repeated_acks_syn_reuse_and_expiry():
    """Verify repeated delayed ACKs absorb, SYN reuses immediately, and expiry does not extend indefinitely."""
    # 1. Repeated delayed ACKs within close_tail_sec are absorbed, but deadline stays anchored to closed_ts (10.5)
    assembler = FlowAssembler(fin_linger_sec=5.0, close_tail_sec=5.0)
    assert assembler.process_packet(_pkt(10.0, tcp_flags=TCP_SYN)) == []
    assert assembler.process_packet(_pkt(10.1, tcp_flags=TCP_FIN | TCP_ACK)) == []
    assert assembler.process_packet(
        _pkt(10.2, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK)
    ) == []
    closed = assembler.process_packet(_pkt(10.5, tcp_flags=TCP_ACK))
    assert len(closed) == 1
    assert closed[0].metadata["termination_reason"] == "tcp_fin"

    # Unrelated 5-tuple traffic during close-tail period is unaffected
    assert assembler.process_packet(_pkt(11.0, dst_port=8443, tcp_flags=TCP_SYN)) == []

    # Three repeated delayed pure ACKs inside [10.5 .. 15.5] are absorbed
    for t_ack in (11.5, 13.0, 15.0):
        assert assembler.process_packet(
            _pkt(t_ack, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_ACK)
        ) == []
    assert assembler.diagnostics.close_tail_packets_absorbed == 3

    # After original deadline expires (15.6 > 10.5 + 5.0), packets start a fresh session rather than extending tombstone
    assert assembler.process_packet(_pkt(15.6, tcp_flags=TCP_ACK)) == []

    # 2. Immediate SYN reuse inside close_tail_sec is NEVER absorbed
    assert assembler.process_packet(_pkt(15.7, dst_port=443, tcp_flags=TCP_SYN)) == []
    assert assembler.process_packet(_pkt(15.8, dst_port=443, tcp_flags=TCP_FIN | TCP_ACK)) == []
    assert assembler.process_packet(
        _pkt(15.9, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=443, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK)
    ) == []
    closed_443 = assembler.process_packet(_pkt(16.0, dst_port=443, tcp_flags=TCP_ACK))
    assert len(closed_443) == 1
    assert closed_443[0].metadata["session_sequence"] == 1

    # Brand new SYN only 0.1s later (16.1s) on the exact same 5-tuple starts session_sequence=2
    assert assembler.process_packet(_pkt(16.1, dst_port=443, tcp_flags=TCP_SYN)) == []
    assert assembler.diagnostics.close_tail_packets_absorbed == 3  # SYN was NOT absorbed

    flushed = assembler.flush()
    assert len(flushed) == 3  # dst_port 8443, dst_port 80 (t=15.6), dst_port 443 (seq=2)
    ports_seq = {(f.features["Destination Port"], f.metadata["session_sequence"]) for f in flushed}
    assert (8443.0, 1) in ports_seq
    assert (443.0, 2) in ports_seq
    assert len(assembler._closed_tcp_tails) == 0


def test_tcp_close_tail_bounded_memory_and_eof_cleanup():
    """Verify close-tail tombstone cache stays bounded by max_closed_tails and clears at EOF."""
    assembler = FlowAssembler(fin_linger_sec=5.0, close_tail_sec=30.0, max_closed_tails=3)

    for i in range(5):
        port = 2000 + i
        assert assembler.process_packet(_pkt(10.0 + i, dst_port=port, tcp_flags=TCP_SYN)) == []
        assert assembler.process_packet(_pkt(10.1 + i, dst_port=port, tcp_flags=TCP_FIN | TCP_ACK)) == []
        assert assembler.process_packet(
            _pkt(10.2 + i, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=port, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK)
        ) == []
        closed = assembler.process_packet(_pkt(10.3 + i, dst_port=port, tcp_flags=TCP_ACK))
        assert len(closed) == 1

    # Bounded tombstone cache never exceeds max_closed_tails=3
    assert len(assembler._closed_tcp_tails) == 3

    # Trailing ACK on most recent closed connection (port 2004) is absorbed cleanly
    assert assembler.process_packet(_pkt(15.0, dst_port=2004, tcp_flags=TCP_ACK)) == []
    assert assembler.diagnostics.close_tail_packets_absorbed == 1

    # EOF while tombstones are active emits no duplicate or phantom flows
    assert assembler.flush() == []
    assert len(assembler._closed_tcp_tails) == 0
    assert assembler.diagnostics.total_flows_emitted == 5


def test_idle_and_active_timeouts_split_flows():
    """Verify 120s idle timeout and 600s active cap split sessions with incrementing sequence."""
    assembler = FlowAssembler(idle_timeout_sec=120.0, active_timeout_sec=600.0)

    # Start flow at t=0
    assert assembler.process_packet(_pkt(0.0, tcp_flags=TCP_SYN)) == []
    # Gap > 120s splits flow #1
    emitted_idle = assembler.process_packet(_pkt(125.0, tcp_flags=TCP_SYN))
    assert len(emitted_idle) == 1
    assert emitted_idle[0].metadata["termination_reason"] == "idle_timeout"
    assert emitted_idle[0].metadata["session_sequence"] == 1

    # Keep active across 600s lifetime (every 100s -> never hits 120s idle)
    for t in [225.0, 325.0, 425.0, 525.0, 625.0, 720.0]:
        assert assembler.process_packet(_pkt(t, tcp_flags=TCP_ACK)) == []

    # Next packet at t=730s exceeds 600s lifetime (730 - 125 = 605 > 600)
    emitted_active = assembler.process_packet(_pkt(730.0, tcp_flags=TCP_ACK))
    assert len(emitted_active) == 1
    assert emitted_active[0].metadata["termination_reason"] == "active_timeout"
    assert emitted_active[0].metadata["is_forced_split"] is True
    assert emitted_active[0].metadata["session_sequence"] == 2

    remaining = assembler.flush()
    assert len(remaining) == 1
    assert remaining[0].metadata["termination_reason"] == "eof"
    assert remaining[0].metadata["session_sequence"] == 3


def test_out_of_order_timestamps_never_negative():
    """Verify [100.050, 100.010, 100.080] excludes negative delta instead of injecting fake 0.0 IAT."""
    pkts = [
        _pkt(100.050, payload_len=10, tcp_flags=TCP_SYN),
        _pkt(100.010, payload_len=20, tcp_flags=TCP_ACK),  # Earlier than previous!
        _pkt(100.080, payload_len=30, tcp_flags=TCP_ACK),
    ]
    assembler = FlowAssembler()
    flows = list(assembler.process_stream(pkts))
    assert len(flows) == 1
    f = flows[0].features

    assert assembler.diagnostics.out_of_order_packets == 1
    assert flows[0].metadata["out_of_order_packets"] == 1
    assert f["Total Fwd Packets"] == 3.0
    assert f["Total Length of Fwd Packets"] == 60.0
    assert f["Flow Duration"] == pytest.approx(70_000.0)
    # Only the genuine positive gap (100.080 - 100.050 = 30,000 us) is added to IATs (no synthetic 0.0!)
    assert f["Flow IAT Min"] == pytest.approx(30_000.0)
    assert f["Flow IAT Max"] == pytest.approx(30_000.0)
    assert f["Fwd IAT Min"] == pytest.approx(30_000.0)
    assert f["Fwd IAT Total"] == pytest.approx(30_000.0)
    assert f["Idle Min"] >= 0.0
    assert f["Active Min"] >= 0.0


def test_out_of_order_opposite_directions_and_multiple():
    """Verify OOO handling across opposite directions and multiple non-monotonic arrivals."""
    pkts = [
        _pkt(200.100, src_port=50000, dst_port=443, payload_len=10, tcp_flags=TCP_SYN),
        # Earlier backward packet
        _pkt(200.040, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=443, dst_port=50000, payload_len=25, tcp_flags=TCP_SYN | TCP_ACK),
        # Another earlier forward packet
        _pkt(200.020, src_port=50000, dst_port=443, payload_len=15, tcp_flags=TCP_ACK),
        # Still earlier backward packet
        _pkt(200.010, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=443, dst_port=50000, payload_len=35, tcp_flags=TCP_ACK),
        # Later forward packet advancing past high-water 200.100
        _pkt(200.210, src_port=50000, dst_port=443, payload_len=20, tcp_flags=TCP_ACK),
    ]
    assembler = FlowAssembler()
    flows = list(assembler.process_stream(pkts))
    assert len(flows) == 1
    f = flows[0].features

    assert flows[0].metadata["out_of_order_packets"] == 3
    assert assembler.diagnostics.out_of_order_packets == 3
    # No packets or bytes lost
    assert f["Total Fwd Packets"] == 3.0
    assert f["Total Backward Packets"] == 2.0
    assert f["Total Length of Fwd Packets"] == 45.0
    assert f["Total Length of Bwd Packets"] == 60.0
    # True min=200.010 to max=200.210 -> 200,000 us
    assert f["Flow Duration"] == pytest.approx(200_000.0)
    # Only positive flow IAT step observed: 200.210 - 200.100 = 110,000 us
    assert f["Flow IAT Min"] == pytest.approx(110_000.0)
    assert f["Fwd IAT Min"] == pytest.approx(110_000.0)
    assert f["Bwd IAT Min"] == 0.0  # Both backward steps were non-positive


def test_malformed_packet_validation_and_zero_payload_allowed():
    """Verify non-finite timestamps/entropy and negative payload_len raise ValueError without mutating state."""
    assembler = FlowAssembler()
    valid_zero_pkt = _pkt(10.0, payload_len=0, tcp_flags=TCP_SYN)
    assert assembler.process_packet(valid_zero_pkt) == []
    assert assembler.diagnostics.total_packets_processed == 1

    bad_packets = [
        _pkt(float("nan")),
        _pkt(float("inf")),
        _pkt(float("-inf")),
        _pkt(11.0, payload_len=-5),
        _pkt(11.0, payload_entropy=float("nan")),
    ]
    for bad in bad_packets:
        with pytest.raises(ValueError):
            assembler.process_packet(bad)

    # Diagnostics and active flows must remain completely uncorrupted
    assert assembler.diagnostics.total_packets_processed == 1
    flushed = assembler.flush()
    assert len(flushed) == 1
    assert flushed[0].features["Total Fwd Packets"] == 1.0


def test_starts_mid_session_detection_syn_synack_ack():
    """Verify SYN-first is not mid-session while SYN+ACK-first and ACK-first are mid-session."""
    assembler = FlowAssembler()

    # 1. Clean initial SYN -> starts_mid_session=False
    f_syn = list(assembler.process_stream([_pkt(1.0, dst_port=1001, tcp_flags=TCP_SYN)]))[0]
    assert f_syn.metadata["starts_mid_session"] is False

    # 2. Server SYN+ACK first -> starts_mid_session=True, first packet remains forward
    f_synack = list(assembler.process_stream([
        _pkt(2.0, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=443, dst_port=51000, tcp_flags=TCP_SYN | TCP_ACK)
    ]))[0]
    assert f_synack.metadata["starts_mid_session"] is True
    assert f_synack.metadata["src_port"] == 443
    assert f_synack.features["Destination Port"] == 51000.0

    # 3. Pure ACK first -> starts_mid_session=True
    f_ack = list(assembler.process_stream([_pkt(3.0, dst_port=1002, tcp_flags=TCP_ACK)]))[0]
    assert f_ack.metadata["starts_mid_session"] is True


def test_sparse_stream_idle_sweep_and_boundaries():
    """Verify sparse streams <1000 packets expire idle flows via high-water clock and exact boundary."""
    # 1. Sparse stream (3 packets total) spanning > 120s
    assembler = FlowAssembler(idle_timeout_sec=120.0, sweep_interval_packets=1000)
    assert assembler.process_packet(_pkt(0.0, dst_port=80, tcp_flags=TCP_SYN)) == []
    # Packet on another active flow at t=119.0 -> exact/under boundary
    assert assembler.process_packet(_pkt(119.0, dst_port=443, tcp_flags=TCP_SYN)) == []
    # Exact boundary at t=120.0 (120.0 - 0.0 == 120.0, not > 120.0) -> Flow 80 stays active
    assert assembler.process_packet(_pkt(120.0, dst_port=443, tcp_flags=TCP_ACK)) == []

    # Out-of-order packet at t=50.0 arrives when high-water is 120.0 -> must NOT regress clock or lose flow
    assert assembler.process_packet(_pkt(50.0, dst_port=8080, tcp_flags=TCP_SYN)) == []

    # Packet on dst_port=443 at t=125.0 advances high-water past 120s -> expires dst_port=80 as idle_timeout!
    expired = assembler.process_packet(_pkt(125.0, dst_port=443, tcp_flags=TCP_ACK))
    assert len(expired) == 1
    assert expired[0].features["Destination Port"] == 80.0
    assert expired[0].metadata["termination_reason"] == "idle_timeout"

    # Active flow (443) and 8080 (last_ts=50.0 -> 125-50=75 <= 120) remain active until EOF
    remaining = assembler.flush()
    assert len(remaining) == 2
    assert {r.features["Destination Port"] for r in remaining} == {443.0, 8080.0}
    assert all(r.metadata["termination_reason"] == "eof" for r in remaining)


# =============================================================================
# 5. Zero-Loss LRU Eviction, EOF Flush & Privacy
# =============================================================================

def test_bounded_table_lru_eviction_zero_loss():
    """Verify exceeding max_active_flows emits oldest flows cleanly without dropping traffic."""
    assembler = FlowAssembler(max_active_flows=5)
    pkts = [
        _pkt(10.0 + i * 0.1, dst_port=1000 + i, payload_len=10, tcp_flags=TCP_SYN)
        for i in range(12)
    ]

    emitted = list(assembler.process_stream(pkts))
    # Every single flow must be accounted for (7 evicted + 5 flushed at EOF)
    assert len(emitted) == 12
    assert assembler.diagnostics.eviction_warning is True
    assert assembler.diagnostics.flows_closed_eviction == 7
    assert assembler.diagnostics.flows_closed_eof == 5
    assert sum(1 for fl in emitted if fl.metadata["is_forced_split"]) == 7
    assert sum(1 for fl in emitted if fl.metadata["termination_reason"] == "eof") == 5


def test_privacy_zero_raw_payload_retention():
    """Verify FlowState, AssembledFlow, and AssemblerDiagnostics retain zero raw payload bytes."""
    secret = b"TOP_SECRET_AUTH_TOKEN_XYZ"
    ip = dpkt.ip.IP(
        p=6,
        src=b"\xc0\xa8\x01\x05",
        dst=b"\x0a\x00\x00\x05",
        data=dpkt.tcp.TCP(sport=44444, dport=443, flags=TCP_PSH | TCP_ACK, win=8192, data=secret),
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)
    buf = io.BytesIO()
    dpkt.pcap.Writer(buf).writepkt(eth, ts=1700000000.0)
    buf.seek(0)

    assembler = FlowAssembler()
    with PcapStreamReader(buf) as reader:
        flows = list(assembler.process_stream(reader.read_packets()))

    assert len(flows) == 1
    flow = flows[0]
    assert "TOP_SECRET" not in repr(flow)
    assert "TOP_SECRET" not in str(assembler.diagnostics.to_dict())
    assert flow.packet_telemetry["entropy_mean"] > 0.0
    assert "entropy_mean" not in flow.features  # Decoupled telemetry


# =============================================================================
# 6. Frozen Detection Model Pipeline Compatibility Verification
# =============================================================================

def test_detection_predictor_and_service_compatibility():
    """Verify AssembledFlow 70-feature dicts pass directly into frozen DetectionPredictor and DetectionService."""
    if not DETECTION_MODEL_PATH.exists():
        pytest.skip("Frozen detection model artifact not present.")

    # Synthesize a realistic TCP conversation in PCAP
    buf = io.BytesIO()
    writer = dpkt.pcap.Writer(buf)
    src = b"\xc0\xa8\x01\x0a"
    dst = b"\x0a\x00\x00\x01"
    frames = [
        (dpkt.tcp.TCP(sport=51000, dport=80, flags=TCP_SYN, win=64240), src, dst, 1000.000),
        (dpkt.tcp.TCP(sport=80, dport=51000, flags=TCP_SYN | TCP_ACK, win=29200), dst, src, 1000.015),
        (dpkt.tcp.TCP(sport=51000, dport=80, flags=TCP_ACK, win=64240), src, dst, 1000.020),
        (dpkt.tcp.TCP(sport=51000, dport=80, flags=TCP_PSH | TCP_ACK, win=64240, data=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), src, dst, 1000.030),
        (dpkt.tcp.TCP(sport=80, dport=51000, flags=TCP_PSH | TCP_ACK, win=29200, data=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"), dst, src, 1000.060),
    ]
    for tcp, s, d, ts in frames:
        eth = dpkt.ethernet.Ethernet(type=0x0800, data=dpkt.ip.IP(p=6, src=s, dst=d, data=tcp))
        writer.writepkt(eth, ts=ts)
    buf.seek(0)

    assembler = FlowAssembler()
    with PcapStreamReader(buf) as reader:
        assembled = list(assembler.process_stream(reader.read_packets()))

    assert len(assembled) == 1
    feature_dict = assembled[0].features
    assert len(feature_dict) == 70

    # 1. Direct DetectionPredictor validation & inference
    predictor = DetectionPredictor(
        model_path=DETECTION_MODEL_PATH,
        label_encoder_path=DETECTION_ENCODER_PATH,
        feature_manifest_path=FEATURES_MANIFEST_PATH,
        imputer_path=DETECTION_IMPUTER_PATH,
        metadata_path=DETECTION_METADATA_PATH,
    )
    single_res = predictor.predict_single(feature_dict)
    assert single_res["predicted_label"] in predictor.class_names
    assert 0.0 <= single_res["confidence"] <= 1.0

    # 2. Direct DetectionService batch validation & inference
    service = DetectionService(predictor=predictor)
    svc_res, status_code = service.detect_flows({"flows": [feature_dict]})
    assert status_code == 200
    assert svc_res["status"] == "success"
    assert svc_res["count"] == 1
    assert svc_res["predictions"][0]["predicted_label"] in predictor.class_names


# =============================================================================
# 7. Clock-Driven Flow Expiration Tests (Task 5B-1)
# =============================================================================

def test_sweep_expired_idle_timeout_without_additional_packets():
    """Verify an idle flow expires cleanly via sweep_expired() during quiet intervals."""
    assembler = FlowAssembler(idle_timeout_sec=120.0, active_timeout_sec=600.0)
    assert assembler.process_packet(_pkt(1000.0, payload_len=32, tcp_flags=TCP_SYN)) == []
    assert assembler.process_packet(
        _pkt(1010.0, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, payload_len=64, tcp_flags=TCP_SYN | TCP_ACK)
    ) == []

    # Before or exactly at 120s idle boundary -> must NOT expire
    assert assembler.sweep_expired(1130.0) == []
    assert len(assembler._active_flows) == 1
    assert assembler.diagnostics.total_flows_emitted == 0

    # After idle timeout -> expires with exact metadata and zero duplicates on repeat
    emitted = assembler.sweep_expired(1130.001)
    assert len(emitted) == 1
    flow = emitted[0]
    assert flow.metadata["termination_reason"] == "idle_timeout"
    assert flow.metadata["packet_count"] == 2
    assert flow.features["Flow Duration"] == pytest.approx(10_000_000.0)
    assert len(assembler._active_flows) == 0
    assert assembler.diagnostics.flows_closed_idle_timeout == 1

    # Repeated sweeps at same or later timestamps must not emit duplicates
    assert assembler.sweep_expired(1130.001) == []
    assert assembler.sweep_expired(1200.0) == []
    assert assembler.diagnostics.total_flows_emitted == 1


def test_sweep_expired_active_timeout_during_quiet_period():
    """Verify long-lived flow exceeding active_timeout_sec expires cleanly on clock sweep."""
    assembler = FlowAssembler(idle_timeout_sec=120.0, active_timeout_sec=600.0)
    assert assembler.process_packet(_pkt(100.0, tcp_flags=TCP_SYN)) == []
    # Continuous keepalive below idle timeout up to t=660 (span=560s)
    for ts in (200.0, 300.0, 400.0, 500.0, 600.0, 660.0):
        assert assembler.process_packet(_pkt(ts, payload_len=20, tcp_flags=TCP_ACK)) == []

    # At t=700.0 (span=600.0s, idle=40.0s) -> must NOT expire yet
    assert assembler.sweep_expired(700.0) == []

    # At t=701.0 (span=601.0 > 600.0, idle=41.0 <= 120.0) -> expires via active_timeout
    emitted = assembler.sweep_expired(701.0)
    assert len(emitted) == 1
    assert emitted[0].metadata["termination_reason"] == "active_timeout"
    assert emitted[0].metadata["is_forced_split"] is True
    assert emitted[0].metadata["session_sequence"] == 1
    assert assembler.diagnostics.flows_closed_active_timeout == 1

    # Repeat sweep emits nothing; subsequent packet starts sequence 2
    assert assembler.sweep_expired(701.0) == []
    assert assembler.process_packet(_pkt(705.0, tcp_flags=TCP_ACK)) == []
    flushed = assembler.flush()
    assert len(flushed) == 1
    assert flushed[0].metadata["session_sequence"] == 2


def test_sweep_expired_preserves_fin_linger_and_close_tail_protection():
    """Verify clock-driven sweep respects FIN-linger wait, records close-tail tombstone, and bounds memory."""
    assembler = FlowAssembler(idle_timeout_sec=120.0, fin_linger_sec=5.0, close_tail_sec=15.0)
    assert assembler.process_packet(_pkt(10.0, tcp_flags=TCP_SYN)) == []
    assert assembler.process_packet(_pkt(10.1, tcp_flags=TCP_FIN | TCP_ACK)) == []
    assert assembler.process_packet(
        _pkt(10.2, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, tcp_flags=TCP_FIN | TCP_ACK)
    ) == []

    # Inside FIN linger window -> stays pending for final ACK
    assert assembler.sweep_expired(15.2) == []
    assert len(assembler._fin_pending_keys) == 1

    # After fin_linger_sec expires without final ACK -> closes cleanly as tcp_fin + creates close-tail tombstone
    emitted = assembler.sweep_expired(15.3)
    assert len(emitted) == 1
    assert emitted[0].metadata["termination_reason"] == "tcp_fin"
    assert len(assembler._fin_pending_keys) == 0
    assert len(assembler._closed_tcp_tails) == 1

    # Delayed pure ACK inside close_tail_sec (last_ts=10.2 + 15.0 = 25.2) is absorbed cleanly
    assert assembler.process_packet(
        _pkt(18.0, src_ip="10.0.0.1", dst_ip="192.168.1.10", src_port=80, dst_port=50000, payload_len=0, tcp_flags=TCP_ACK)
    ) == []
    assert assembler.diagnostics.close_tail_packets_absorbed == 1
    assert len(assembler._active_flows) == 0

    # Advancing sweep past close_tail_sec cleans expired tombstone without emitting flows
    assert assembler.sweep_expired(26.0) == []
    assert len(assembler._closed_tcp_tails) == 0

    # Brand new connection starts normally
    assert assembler.process_packet(_pkt(27.0, tcp_flags=TCP_SYN)) == []
    assert assembler.flush()[0].metadata["session_sequence"] == 2


def test_sweep_expired_rejects_invalid_timestamps_without_mutation():
    """Verify non-finite, negative, boolean, and non-numeric sweep timestamps raise without mutating state."""
    assembler = FlowAssembler(idle_timeout_sec=10.0)
    assembler.process_packet(_pkt(100.0, tcp_flags=TCP_SYN))

    invalid_ts = [float("nan"), float("inf"), float("-inf"), -1.0, True, False, None, "200.0"]
    for bad in invalid_ts:
        with pytest.raises(ValueError):
            assembler.sweep_expired(bad)  # type: ignore[arg-type]

    # Active flow and counters must remain untouched
    assert len(assembler._active_flows) == 1
    assert assembler.diagnostics.total_flows_emitted == 0
    assert assembler.diagnostics.flows_closed_idle_timeout == 0

    # Valid sweep afterward works cleanly
    assert len(assembler.sweep_expired(115.0)) == 1
