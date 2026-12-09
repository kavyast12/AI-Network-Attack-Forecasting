"""
Unit Test Suite for PacketFeatureExtractor (Task 3E).

Covers:
- TCP, UDP, ICMP, and unsupported-L4 protocol counters
- Packet length, payload length, and payload entropy statistics
- Directional statistics (unconfigured, local_ips, local_subnets, internal/transit unknown)
- TCP flag counters
- Inter-arrival time statistics and throughput rates
- Zero-duration windows (single packet and equal timestamps)
- Empty window snapshots
- Input validation (invalid timestamps, lengths, entropy, non-ParsedPacket) without state mutation
- Out-of-order timestamps (true duration, no fake 0.0 IATs, out_of_order_packets count)
- Observation window reset behavior
- Bounded O(1) memory & PcapStreamReader end-to-end streaming
- Strict finiteness of all numeric outputs and zero payload retention
"""

import io
import math
import statistics
import tracemalloc

import dpkt
import pytest

from src.ingestion.flow_assembler import (
    TCP_ACK,
    TCP_CWR,
    TCP_ECE,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
)
from src.ingestion.packet_feature_extractor import PacketFeatureExtractor
from src.ingestion.pcap_parser import ParsedPacket, PcapStreamReader


def _pkt(
    ts: float,
    src_ip: str = "192.168.1.10",
    dst_ip: str = "93.184.216.34",
    src_port: int = 51000,
    dst_port: int = 443,
    protocol: int = 6,
    ip_len: int = 60,
    header_len: int = 40,
    payload_len: int = 20,
    payload_entropy: float = 3.5,
    tcp_flags: int = 0,
    tcp_window: int = 64240,
    l4_header_len: int = 20,
) -> ParsedPacket:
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
        is_fragment=False,
        is_first_fragment=False,
        l4_header_len=l4_header_len,
    )


def _assert_all_numeric_finite(snap: dict) -> None:
    for key, val in snap.items():
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            assert math.isfinite(val), f"Non-finite value for {key}: {val!r}"


# =============================================================================
# 1. Empty Snapshot & Zero-Duration Windows
# =============================================================================

def test_empty_window_snapshot():
    """Verify snapshot() on a fresh extractor returns finite zeroed counts safely."""
    extractor = PacketFeatureExtractor()
    snap = extractor.snapshot()

    assert snap["packet_count"] == 0
    assert snap["total_bytes"] == 0
    assert snap["first_timestamp"] is None
    assert snap["last_timestamp"] is None
    assert snap["window_duration_sec"] == 0.0
    assert snap["packet_rate_per_sec"] == 0.0
    assert snap["byte_rate_per_sec"] == 0.0
    assert snap["packet_len_mean"] == 0.0
    assert snap["packet_len_std"] == 0.0
    assert snap["iat_mean_us"] == 0.0
    assert snap["payload_entropy_mean"] == 0.0
    assert snap["direction_configured"] is False
    _assert_all_numeric_finite(snap)


def test_zero_duration_single_and_identical_timestamp_windows():
    """Verify single-packet and equal-timestamp windows handle zero duration with 0.0 rates."""
    # Single packet window
    ext_single = PacketFeatureExtractor()
    ext_single.process_packet(_pkt(100.0, ip_len=84, payload_len=44, payload_entropy=4.0))
    snap1 = ext_single.snapshot()
    assert snap1["packet_count"] == 1
    assert snap1["total_bytes"] == 84
    assert snap1["window_duration_sec"] == 0.0
    assert snap1["packet_rate_per_sec"] == 0.0
    assert snap1["byte_rate_per_sec"] == 0.0
    assert snap1["packet_len_std"] == 0.0
    assert snap1["iat_mean_us"] == 0.0
    _assert_all_numeric_finite(snap1)

    # Multi-packet window with identical timestamps
    ext_same_ts = PacketFeatureExtractor()
    ext_same_ts.process_packet(_pkt(200.0, ip_len=60, payload_len=20, payload_entropy=2.0))
    ext_same_ts.process_packet(_pkt(200.0, ip_len=140, payload_len=100, payload_entropy=6.0))
    snap2 = ext_same_ts.snapshot()
    assert snap2["packet_count"] == 2
    assert snap2["total_bytes"] == 200
    assert snap2["window_duration_sec"] == 0.0
    assert snap2["packet_rate_per_sec"] == 0.0
    assert snap2["byte_rate_per_sec"] == 0.0
    assert snap2["iat_min_us"] == 0.0
    assert snap2["iat_max_us"] == 0.0
    _assert_all_numeric_finite(snap2)


# =============================================================================
# 2. Protocols, TCP Flags, Packet/Payload Lengths, Entropy, IAT & Rates
# =============================================================================

def test_protocols_flags_lengths_entropy_iat_and_rates():
    """Verify TCP/UDP/ICMP counts, TCP flags, length/payload/entropy stats, IATs, and rates."""
    pkts = [
        # t=10.000s: TCP SYN (ip=60, payload=0, entropy=0.0)
        _pkt(10.000, protocol=6, ip_len=60, header_len=40, payload_len=0, payload_entropy=0.0, tcp_flags=TCP_SYN),
        # t=10.100s: TCP PSH|ACK|ECE (ip=140, payload=100, entropy=4.0)
        _pkt(10.100, protocol=6, ip_len=140, header_len=40, payload_len=100, payload_entropy=4.0, tcp_flags=TCP_PSH | TCP_ACK | TCP_ECE),
        # t=10.300s: UDP (ip=78, payload=50, entropy=6.0) -> non-TCP flags must NOT increment
        _pkt(10.300, protocol=17, ip_len=78, header_len=28, payload_len=50, payload_entropy=6.0, tcp_flags=0, l4_header_len=8),
        # t=10.600s: ICMP (ip=64, payload=36, entropy=2.0)
        _pkt(10.600, src_port=0, dst_port=0, protocol=1, ip_len=64, header_len=28, payload_len=36, payload_entropy=2.0, tcp_flags=0, l4_header_len=0),
        # t=11.000s: TCP FIN|RST|URG|CWR|ACK (ip=40, payload=0, entropy=0.0)
        _pkt(11.000, protocol=6, ip_len=40, header_len=40, payload_len=0, payload_entropy=0.0, tcp_flags=TCP_FIN | TCP_RST | TCP_URG | TCP_CWR | TCP_ACK),
    ]

    extractor = PacketFeatureExtractor()
    snap = extractor.process_stream(pkts)

    assert snap["packet_count"] == 5
    assert snap["total_bytes"] == 60 + 140 + 78 + 64 + 40
    assert snap["window_duration_sec"] == pytest.approx(1.0)
    assert snap["window_duration_us"] == pytest.approx(1_000_000.0)
    assert snap["packet_rate_per_sec"] == pytest.approx(5.0)
    assert snap["byte_rate_per_sec"] == pytest.approx(382.0)

    # Protocol counts
    assert snap["tcp_packet_count"] == 3
    assert snap["udp_packet_count"] == 1
    assert snap["icmp_packet_count"] == 1
    assert snap["other_protocol_packet_count"] == 0

    # TCP flag counts
    assert snap["tcp_syn_count"] == 1
    assert snap["tcp_ack_count"] == 2
    assert snap["tcp_fin_count"] == 1
    assert snap["tcp_rst_count"] == 1
    assert snap["tcp_psh_count"] == 1
    assert snap["tcp_urg_count"] == 1
    assert snap["tcp_cwe_count"] == 1
    assert snap["tcp_ece_count"] == 1

    # Packet lengths (ip_len)
    pkt_lens = [60, 140, 78, 64, 40]
    assert snap["packet_len_min"] == 40.0
    assert snap["packet_len_max"] == 140.0
    assert snap["packet_len_mean"] == pytest.approx(statistics.mean(pkt_lens))
    assert snap["packet_len_std"] == pytest.approx(statistics.stdev(pkt_lens))
    assert snap["packet_len_variance"] == pytest.approx(statistics.variance(pkt_lens))

    # Payload lengths
    payload_lens = [0, 100, 50, 36, 0]
    assert snap["payload_bytes_total"] == sum(payload_lens)
    assert snap["payload_len_min"] == 0.0
    assert snap["payload_len_max"] == 100.0
    assert snap["payload_len_mean"] == pytest.approx(statistics.mean(payload_lens))
    assert snap["payload_len_std"] == pytest.approx(statistics.stdev(payload_lens))

    # Payload entropy (computed over non-empty payloads: [4.0, 6.0, 2.0])
    assert snap["nonempty_payload_packet_count"] == 3
    assert snap["payload_entropy_min"] == pytest.approx(2.0)
    assert snap["payload_entropy_max"] == pytest.approx(6.0)
    assert snap["payload_entropy_mean"] == pytest.approx(4.0)
    assert snap["payload_entropy_std"] == pytest.approx(statistics.stdev([4.0, 6.0, 2.0]))

    # IAT statistics (us): [100k, 200k, 300k, 400k]
    iats_us = [100_000.0, 200_000.0, 300_000.0, 400_000.0]
    assert snap["iat_min_us"] == pytest.approx(100_000.0)
    assert snap["iat_max_us"] == pytest.approx(400_000.0)
    assert snap["iat_mean_us"] == pytest.approx(statistics.mean(iats_us))
    assert snap["iat_std_us"] == pytest.approx(statistics.stdev(iats_us))
    assert snap["out_of_order_packets"] == 0
    _assert_all_numeric_finite(snap)


# =============================================================================
# 3. Directional Statistics
# =============================================================================

def test_directional_statistics_configured_and_unknown():
    """Verify incoming, outgoing, and unknown directional counters with local_ips and local_subnets."""
    # 1. Without configuration -> all packets marked unknown
    ext_unconf = PacketFeatureExtractor()
    ext_unconf.process_packet(_pkt(1.0, src_ip="192.168.1.50", dst_ip="8.8.8.8", ip_len=100))
    snap_unconf = ext_unconf.snapshot()
    assert snap_unconf["direction_configured"] is False
    assert snap_unconf["incoming_packet_count"] == 0
    assert snap_unconf["outgoing_packet_count"] == 0
    assert snap_unconf["unknown_direction_packet_count"] == 1
    assert snap_unconf["unknown_direction_bytes"] == 100

    # 2. With local_ips and local_subnets -> distinguishes outgoing, incoming, internal/transit unknown
    ext_conf = PacketFeatureExtractor(
        local_ips=["192.168.1.50"],
        local_subnets=["10.0.0.0/24"],
    )
    # Outgoing (local IP -> external)
    ext_conf.process_packet(_pkt(1.0, src_ip="192.168.1.50", dst_ip="8.8.8.8", ip_len=70))
    # Outgoing (local subnet -> external)
    ext_conf.process_packet(_pkt(1.1, src_ip="10.0.0.25", dst_ip="1.1.1.1", ip_len=80))
    # Incoming (external -> local IP)
    ext_conf.process_packet(_pkt(1.2, src_ip="8.8.8.8", dst_ip="192.168.1.50", ip_len=200))
    # Internal local-to-local -> unknown
    ext_conf.process_packet(_pkt(1.3, src_ip="192.168.1.50", dst_ip="10.0.0.5", ip_len=60))
    # External-to-external transit -> unknown
    ext_conf.process_packet(_pkt(1.4, src_ip="1.1.1.1", dst_ip="8.8.8.8", ip_len=50))

    snap = ext_conf.snapshot()
    assert snap["direction_configured"] is True
    assert snap["outgoing_packet_count"] == 2
    assert snap["outgoing_bytes"] == 150
    assert snap["incoming_packet_count"] == 1
    assert snap["incoming_bytes"] == 200
    assert snap["unknown_direction_packet_count"] == 2
    assert snap["unknown_direction_bytes"] == 110


# =============================================================================
# 4. Out-of-Order Timestamps, Input Validation & Reset Behavior
# =============================================================================

def test_out_of_order_timestamps_policy():
    """Verify OOO packets preserve volume and duration while excluding negative IAT intervals."""
    pkts = [
        _pkt(100.050, ip_len=60),
        _pkt(100.010, ip_len=80),   # Out of order (< 100.050)
        _pkt(100.080, ip_len=100),  # Monotonic advance (+30,000 us past high-water 100.050)
    ]
    extractor = PacketFeatureExtractor()
    snap = extractor.process_stream(pkts)

    assert snap["packet_count"] == 3
    assert snap["total_bytes"] == 240
    assert snap["first_timestamp"] == pytest.approx(100.010)
    assert snap["last_timestamp"] == pytest.approx(100.080)
    assert snap["window_duration_sec"] == pytest.approx(0.070)
    assert snap["out_of_order_packets"] == 1
    # Only the non-negative monotonic step (100.080 - 100.050 = 30,000 us) enters IAT stats
    assert snap["iat_min_us"] == pytest.approx(30_000.0)
    assert snap["iat_max_us"] == pytest.approx(30_000.0)
    _assert_all_numeric_finite(snap)


def test_invalid_inputs_rejected_without_state_mutation():
    """Verify non-finite timestamps/entropy, negative lengths, and wrong types raise cleanly."""
    extractor = PacketFeatureExtractor()
    extractor.process_packet(_pkt(50.0, ip_len=100, payload_len=60, payload_entropy=5.0))

    invalid_pkts = [
        _pkt(float("nan")),
        _pkt(float("inf")),
        _pkt(float("-inf")),
        _pkt(51.0, ip_len=-1),
        _pkt(51.0, header_len=-10),
        _pkt(51.0, payload_len=-5),
        _pkt(51.0, payload_entropy=-0.1),
        _pkt(51.0, payload_entropy=8.5),
        _pkt(51.0, payload_entropy=float("nan")),
    ]
    for bad in invalid_pkts:
        with pytest.raises(ValueError):
            extractor.process_packet(bad)

    with pytest.raises(TypeError):
        extractor.process_packet({"timestamp": 51.0})  # type: ignore[arg-type]

    # State from the 1 valid packet must remain intact
    snap = extractor.snapshot()
    assert snap["packet_count"] == 1
    assert snap["total_bytes"] == 100


def test_reset_observation_window():
    """Verify reset() clears all accumulators while retaining configured local endpoints."""
    extractor = PacketFeatureExtractor(local_ips=["192.168.1.50"])
    extractor.process_packet(_pkt(1.0, src_ip="192.168.1.50", dst_ip="8.8.8.8", ip_len=120, tcp_flags=TCP_SYN))
    assert extractor.snapshot()["packet_count"] == 1

    extractor.reset()
    empty_snap = extractor.snapshot()
    assert empty_snap["packet_count"] == 0
    assert empty_snap["total_bytes"] == 0
    assert empty_snap["tcp_syn_count"] == 0
    assert empty_snap["outgoing_packet_count"] == 0
    assert empty_snap["direction_configured"] is True

    # Process new independent window
    extractor.process_packet(_pkt(500.0, src_ip="8.8.8.8", dst_ip="192.168.1.50", ip_len=90, protocol=17, tcp_flags=0, l4_header_len=8))
    new_snap = extractor.snapshot()
    assert new_snap["packet_count"] == 1
    assert new_snap["total_bytes"] == 90
    assert new_snap["incoming_packet_count"] == 1
    assert new_snap["udp_packet_count"] == 1
    assert new_snap["first_timestamp"] == 500.0


# =============================================================================
# 5. Bounded Memory & PcapStreamReader Integration
# =============================================================================

def test_bounded_memory_and_zero_payload_retention():
    """Verify extractor maintains flat O(1) memory over thousands of packets and never stores payloads."""
    extractor = PacketFeatureExtractor(local_ips=["192.168.1.10"])
    sample_pkt = _pkt(1.0, ip_len=128, payload_len=88, payload_entropy=7.2, tcp_flags=TCP_ACK)

    tracemalloc.start()
    try:
        # Warm up once
        extractor.process_packet(sample_pkt)
        _, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()

        for i in range(5000):
            extractor.process_packet(_pkt(2.0 + i * 0.001, ip_len=128, payload_len=88, payload_entropy=7.2, tcp_flags=TCP_ACK))

        current_mem, peak_mem = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    # Memory growth across 5000 packets must remain negligible (no per-packet storage)
    assert peak_mem < 128 * 1024
    assert current_mem < 64 * 1024

    # Verify zero packet lists or payload buffers exist on the extractor
    for attr_val in extractor.__dict__.values():
        if isinstance(attr_val, list):
            assert len(attr_val) == 0


def test_integration_with_pcap_stream_reader():
    """Verify PacketFeatureExtractor consumes real PcapStreamReader ParsedPackets without storing secrets."""
    secret = b"LIVE_WIFI_SENSITIVE_PAYLOAD"
    buf = io.BytesIO()
    writer = dpkt.pcap.Writer(buf)
    pkts_in = [
        (dpkt.ethernet.Ethernet(type=0x0800, data=dpkt.ip.IP(p=6, src=b"\xc0\xa8\x01\x0a", dst=b"\x08\x08\x08\x08", data=dpkt.tcp.TCP(sport=50000, dport=443, flags=TCP_SYN, win=65535))), 1700000000.0),
        (dpkt.ethernet.Ethernet(type=0x0800, data=dpkt.ip.IP(p=6, src=b"\xc0\xa8\x01\x0a", dst=b"\x08\x08\x08\x08", data=dpkt.tcp.TCP(sport=50000, dport=443, flags=TCP_PSH | TCP_ACK, win=65535, data=secret))), 1700000000.5),
    ]
    for eth, ts in pkts_in:
        writer.writepkt(eth, ts=ts)
    buf.seek(0)

    extractor = PacketFeatureExtractor(local_ips=["192.168.1.10"])
    with PcapStreamReader(buf) as reader:
        snap = extractor.process_stream(reader.read_packets())

    assert snap["packet_count"] == 2
    assert snap["outgoing_packet_count"] == 2
    assert snap["tcp_packet_count"] == 2
    assert snap["payload_bytes_total"] == len(secret)
    assert snap["payload_entropy_mean"] > 0.0
    assert snap["window_duration_sec"] == pytest.approx(0.5)
    assert "SENSITIVE_PAYLOAD" not in repr(snap)
    _assert_all_numeric_finite(snap)
