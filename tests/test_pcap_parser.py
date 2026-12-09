"""
Unit Test Suite for Streaming PCAP/PCAPNG Packet Parser (Phase 1, Task 2).

Verifies:
- Shannon entropy calculation correctness and edge cases
- Classic PCAP and PCAPNG streaming parsing with automatic format detection
- Link-layer decapsulation (Ethernet, 802.1Q VLAN, Linux Cooked v1, BSD Loopback, Raw IP)
- Rejection of Linux Cooked v2 (SLL2) and mixed-interface PCAPNG files
- Parsing of IPv4 TCP, UDP, and ICMP packets
- Filtering of IPv6 packets and non-initial IP fragments
- Ephemeral payload privacy: zero payload exposure on ParsedPacket
- Error handling on malformed magic bytes and corrupted frames
"""

import io
import math
import struct
import tempfile
from pathlib import Path

import dpkt
import pytest

from src.ingestion.pcap_parser import (
    PcapStreamReader,
    ParsedPacket,
    calculate_shannon_entropy,
    PcapParserError,
    InvalidPcapHeaderError,
    UnsupportedLinkTypeError,
    DLT_EN10MB,
    DLT_LINUX_SLL,
    DLT_LINUX_SLL2,
    DLT_NULL,
    DLT_RAW,
)


# =============================================================================
# 1. Shannon Entropy Unit Tests
# =============================================================================

def test_shannon_entropy_calculation():
    """Verify Shannon entropy mathematical properties."""
    # Empty data
    assert calculate_shannon_entropy(b"") == 0.0

    # Single repeated byte (zero entropy)
    assert calculate_shannon_entropy(b"\x00" * 100) == 0.0
    assert calculate_shannon_entropy(b"A" * 50) == 0.0

    # Two alternating bytes with 50/50 probability (H = 1.0 bit/byte)
    alt = b"\x00\x01" * 100
    assert pytest.approx(calculate_shannon_entropy(alt), abs=1e-5) == 1.0

    # Uniform distribution across all 256 bytes (H = 8.0 bits/byte)
    all_bytes = bytes(range(256))
    assert pytest.approx(calculate_shannon_entropy(all_bytes), abs=1e-5) == 8.0


# =============================================================================
# Helper Functions: Synthetic Capture Builders
# =============================================================================

def _create_synthetic_pcap_stream(packets_with_ts, dlt=DLT_EN10MB) -> io.BytesIO:
    """Creates an in-memory classic PCAP stream."""
    buf = io.BytesIO()
    writer = dpkt.pcap.Writer(buf, linktype=dlt)
    for pkt, ts in packets_with_ts:
        writer.writepkt(pkt, ts=ts)
    buf.seek(0)
    return buf


def _create_synthetic_pcapng_stream(packets_with_ts) -> io.BytesIO:
    """Creates an in-memory PCAPNG stream."""
    buf = io.BytesIO()
    writer = dpkt.pcapng.Writer(buf)
    for pkt, ts in packets_with_ts:
        writer.writepkt(bytes(pkt), ts=ts)
    buf.seek(0)
    return buf


# =============================================================================
# 2. Classic PCAP Ingestion Tests
# =============================================================================

def test_classic_pcap_ipv4_tcp():
    """Verify classic PCAP parsing for IPv4 TCP packets."""
    ip = dpkt.ip.IP(
        p=6,
        src=b"\xc0\xa8\x01\x64",  # 192.168.1.100
        dst=b"\x0a\x00\x00\x01",  # 10.0.0.1
        data=dpkt.tcp.TCP(
            sport=54321,
            dport=443,
            flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
            win=65535,
            data=b"SECRET_PAYLOAD_12345"
        )
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)

    stream = _create_synthetic_pcap_stream([(eth, 1700000000.123456)])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    p = packets[0]
    assert p.timestamp == 1700000000.123456
    assert p.src_ip == "192.168.1.100"
    assert p.dst_ip == "10.0.0.1"
    assert p.src_port == 54321
    assert p.dst_port == 443
    assert p.protocol == 6
    assert p.tcp_window == 65535
    assert (p.tcp_flags & dpkt.tcp.TH_PUSH) != 0
    assert (p.tcp_flags & dpkt.tcp.TH_ACK) != 0
    assert p.payload_len == len(b"SECRET_PAYLOAD_12345")
    assert p.payload_entropy > 0.0

    # Diagnostics check
    assert reader.diagnostics.format == "pcap"
    assert reader.diagnostics.total_packets_read == 1
    assert reader.diagnostics.ipv4_packets_parsed == 1
    assert reader.diagnostics.tcp_packets_parsed == 1


def test_classic_pcap_ipv4_udp():
    """Verify classic PCAP parsing for IPv4 UDP packets."""
    ip = dpkt.ip.IP(
        p=17,
        src=b"\x0a\x00\x00\x05",  # 10.0.0.5
        dst=b"\x08\x08\x08\x08",  # 8.8.8.8
        data=dpkt.udp.UDP(
            sport=53000,
            dport=53,
            data=b"\x12\x34\x01\x00\x00\x01\x00\x00"
        )
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)

    stream = _create_synthetic_pcap_stream([(eth, 1700000001.0)])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    p = packets[0]
    assert p.protocol == 17
    assert p.src_port == 53000
    assert p.dst_port == 53
    assert p.tcp_flags == 0
    assert p.tcp_window == -1
    assert p.payload_len == 8
    assert reader.diagnostics.udp_packets_parsed == 1


def test_classic_pcap_icmp():
    """Verify classic PCAP parsing for ICMP packets."""
    ip = dpkt.ip.IP(
        p=1,
        src=b"\xc0\xa8\x01\x01",
        dst=b"\xc0\xa8\x01\x02",
        data=dpkt.icmp.ICMP(
            type=8,  # Echo Request
            code=0,
            data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"pingpayload")
        )
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)

    stream = _create_synthetic_pcap_stream([(eth, 1700000002.0)])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    p = packets[0]
    assert p.protocol == 1
    assert p.src_port == 0
    assert p.dst_port == 0
    assert reader.diagnostics.icmp_packets_parsed == 1


# =============================================================================
# 3. Link-Layer Decapsulation Tests
# =============================================================================

def test_vlan_8021q_decapsulation():
    """Verify 802.1Q VLAN tagged frames are decapsulated properly."""
    ip = dpkt.ip.IP(
        p=6,
        src=b"\x0a\x0a\x0a\x01",
        dst=b"\x0a\x0a\x0a\x02",
        data=dpkt.tcp.TCP(sport=80, dport=8080, flags=2, win=1024)
    )
    # Ethernet II frame with 802.1Q tag
    # Dest MAC (6) | Src MAC (6) | 0x8100 (2) | VLAN TCI (2) | 0x0800 (2) | IP Payload
    eth_raw = (
        b"\x00\x11\x22\x33\x44\x55" +
        b"\x66\x77\x88\x99\xaa\xbb" +
        b"\x81\x00" + b"\x00\x64" +  # VLAN ID 100
        b"\x08\x00" + bytes(ip)
    )

    stream = _create_synthetic_pcap_stream([(eth_raw, 1700000003.0)])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    p = packets[0]
    assert p.src_ip == "10.10.10.1"
    assert p.dst_ip == "10.10.10.2"
    assert p.src_port == 80
    assert p.dst_port == 8080


def test_linux_cooked_sll_v1():
    """Verify Linux Cooked Capture v1 (DLT_LINUX_SLL, LinkType 113) decapsulation."""
    ip = dpkt.ip.IP(
        p=17,
        src=b"\xc0\xa8\x0a\x01",
        dst=b"\xc0\xa8\x0a\x02",
        data=dpkt.udp.UDP(sport=123, dport=123, data=b"\x00" * 48)
    )
    # SLL v1 header is 16 bytes: pkt_type(2), arphrd(2), addr_len(2), addr(8), proto(2)
    sll_hdr = struct.pack("!HHHQH", 0, 1, 6, 0x112233445566, 0x0800)
    raw_packet = sll_hdr + bytes(ip)

    stream = _create_synthetic_pcap_stream([(raw_packet, 1700000004.0)], dlt=DLT_LINUX_SLL)
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    p = packets[0]
    assert p.src_ip == "192.168.10.1"
    assert p.protocol == 17
    assert p.src_port == 123


def test_linux_cooked_sll2_rejection():
    """Verify Linux Cooked Capture v2 (LinkType 276) is rejected with clear diagnostic."""
    buf = io.BytesIO()
    # Write a PCAP header with linktype 276
    writer = dpkt.pcap.Writer(buf, linktype=DLT_LINUX_SLL2)
    buf.seek(0)

    with pytest.raises(UnsupportedLinkTypeError) as exc_info:
        PcapStreamReader(buf)

    assert "Linux Cooked Capture v2 (SLL2, LinkType 276) is not supported in Phase 1" in str(exc_info.value)


def test_bsd_loopback():
    """Verify BSD Loopback (DLT_NULL, LinkType 0) decapsulation."""
    ip = dpkt.ip.IP(
        p=6,
        src=b"\x7f\x00\x00\x01",
        dst=b"\x7f\x00\x00\x01",
        data=dpkt.tcp.TCP(sport=9000, dport=9001, flags=2)
    )
    # 4-byte family (2 = AF_INET)
    null_hdr = struct.pack("<I", 2)
    raw_packet = null_hdr + bytes(ip)

    stream = _create_synthetic_pcap_stream([(raw_packet, 1700000005.0)], dlt=DLT_NULL)
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    assert packets[0].src_ip == "127.0.0.1"
    assert packets[0].src_port == 9000


def test_raw_ip():
    """Verify Raw IP (DLT_RAW, LinkType 12) decapsulation."""
    ip = dpkt.ip.IP(
        p=6,
        src=b"\x01\x01\x01\x01",
        dst=b"\x02\x02\x02\x02",
        data=dpkt.tcp.TCP(sport=1000, dport=2000, flags=2)
    )

    stream = _create_synthetic_pcap_stream([(bytes(ip), 1700000006.0)], dlt=DLT_RAW)
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    assert packets[0].src_ip == "1.1.1.1"
    assert packets[0].dst_ip == "2.2.2.2"


# =============================================================================
# 4. PCAPNG Format & Multi-Interface Tests
# =============================================================================

def test_pcapng_parsing():
    """Verify PCAPNG stream decoding with automatic format detection."""
    ip = dpkt.ip.IP(
        p=6,
        src=b"\xc0\xa8\x00\x01",
        dst=b"\xc0\xa8\x00\x02",
        data=dpkt.tcp.TCP(sport=80, dport=12345, flags=16, win=4096, data=b"pcapng_test")
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)

    stream = _create_synthetic_pcapng_stream([(eth, 1700000007.5)])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    p = packets[0]
    assert reader.diagnostics.format == "pcapng"
    assert p.timestamp == 1700000007.5
    assert p.src_ip == "192.168.0.1"
    assert p.dst_ip == "192.168.0.2"
    assert p.src_port == 80
    assert p.dst_port == 12345
    assert p.payload_len == len(b"pcapng_test")


def test_pcapng_mixed_interface_rejection():
    """Verify that PCAPNG with conflicting interface link types is rejected (Remedy H-1)."""
    shb = dpkt.pcapng.SectionHeaderBlock()
    idb1 = dpkt.pcapng.InterfaceDescriptionBlock(linktype=1)
    idb2 = dpkt.pcapng.InterfaceDescriptionBlock(linktype=113)
    buf = io.BytesIO(bytes(shb) + bytes(idb1) + bytes(idb2))

    with pytest.raises(UnsupportedLinkTypeError) as exc_info:
        PcapStreamReader(buf)

    assert "conflicting link types" in str(exc_info.value)


# =============================================================================
# 5. Filtering, Fragments & Corrupted Frames Tests
# =============================================================================

def test_ipv6_packets_filtered():
    """Verify IPv6 packets are accounted for in diagnostics and excluded from IPv4 flow output."""
    # IPv6 packet inside Ethernet II frame
    eth = dpkt.ethernet.Ethernet(
        type=0x86DD,
        data=b"\x60\x00\x00\x00\x00\x20\x06\x40" + (b"\x00" * 32) + (b"\x00" * 32)
    )

    stream = _create_synthetic_pcap_stream([(eth, 1700000008.0)])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 0
    assert reader.diagnostics.ipv6_packets_filtered == 1
    assert reader.diagnostics.total_packets_read == 1


def test_ip_fragmentation_handling():
    """Verify first fragments are parsed and subsequent fragments are safely skipped."""
    # Initial fragment: offset = 0, More Fragments MF = 1
    ip_first = dpkt.ip.IP(
        p=6,
        mf=1,
        offset=0,
        src=b"\x0a\x01\x01\x01",
        dst=b"\x0a\x01\x01\x02",
        data=dpkt.tcp.TCP(sport=3000, dport=4000, flags=2, win=8192)
    )
    eth_first = dpkt.ethernet.Ethernet(type=0x0800, data=ip_first)

    # Subsequent fragment: offset = 8 (64 bytes), MF = 0 (lacks TCP header)
    ip_sub = dpkt.ip.IP(
        p=6,
        mf=0,
        offset=8,
        src=b"\x0a\x01\x01\x01",
        dst=b"\x0a\x01\x01\x02",
        data=b"\x00" * 64
    )
    eth_sub = dpkt.ethernet.Ethernet(type=0x0800, data=ip_sub)

    stream = _create_synthetic_pcap_stream([
        (eth_first, 1700000009.0),
        (eth_sub, 1700000009.1),
    ])

    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    # Only the initial fragment containing L4 ports should be yielded
    assert len(packets) == 1
    assert packets[0].is_first_fragment is True
    assert packets[0].is_fragment is True
    assert packets[0].src_port == 3000
    assert reader.diagnostics.fragment_packets_skipped == 1


def test_invalid_header_rejection():
    """Verify malformed magic bytes and truncated headers are rejected."""
    # Empty stream
    with pytest.raises(InvalidPcapHeaderError) as exc_empty:
        PcapStreamReader(io.BytesIO(b""))
    assert "empty or too short" in str(exc_empty.value)

    # Non-pcap file (e.g. text or random bytes)
    with pytest.raises(InvalidPcapHeaderError) as exc_magic:
        PcapStreamReader(io.BytesIO(b"RANDOM_NON_PCAP_BYTES_12345678"))
    assert "invalid magic bytes" in str(exc_magic.value)


def test_corrupted_packet_handling():
    """Verify that a corrupted frame inside a valid PCAP does not crash the stream."""
    # Valid TCP packet
    ip_good = dpkt.ip.IP(
        p=6,
        src=b"\x0a\x00\x00\x01",
        dst=b"\x0a\x00\x00\x02",
        data=dpkt.tcp.TCP(sport=1111, dport=2222, flags=2)
    )
    eth_good = dpkt.ethernet.Ethernet(type=0x0800, data=ip_good)

    # Corrupted packet: Ethernet header followed by truncated 5-byte garbage (too short for IPv4)
    corrupted_frame = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00\x45\x00\x00"

    stream = _create_synthetic_pcap_stream([
        (eth_good, 1700000010.0),
        (corrupted_frame, 1700000010.1),
        (eth_good, 1700000010.2),
    ])

    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    # The 2 valid packets should be parsed; the corrupted frame dropped cleanly
    assert len(packets) == 2
    assert reader.diagnostics.total_packets_read == 3
    assert reader.diagnostics.corrupted_packets_dropped == 1


# =============================================================================
# 6. Ephemeral Payload Privacy Guarantee Test
# =============================================================================

def test_privacy_zero_payload_exposure():
    """Verify that ParsedPacket objects do not retain or expose raw payload bytes."""
    secret = b"CONFIDENTIAL_USER_CREDENTIALS_AND_TOKENS"
    ip = dpkt.ip.IP(
        p=6,
        src=b"\xc0\xa8\x01\x01",
        dst=b"\xc0\xa8\x01\x02",
        data=dpkt.tcp.TCP(sport=443, dport=55555, flags=24, win=32768, data=secret)
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)

    stream = _create_synthetic_pcap_stream([(eth, 1700000011.0)])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    pkt = packets[0]

    # Verify no payload bytes attribute exists on the object
    assert not hasattr(pkt, "payload")
    assert not hasattr(pkt, "data")
    assert not hasattr(pkt, "raw")
    assert not hasattr(pkt, "payload_bytes")

    # Only statistical scalars should be accessible
    assert pkt.payload_len == len(secret)
    assert pkt.payload_entropy == pytest.approx(calculate_shannon_entropy(secret), abs=1e-5)

    # Ensure raw payload string/bytes never appear in representations or diagnostics
    assert "CONFIDENTIAL" not in repr(pkt)
    assert "CONFIDENTIAL" not in str(reader.diagnostics.to_dict())


# =============================================================================
# 7. File Path & Context Manager Handling Test
# =============================================================================

def test_file_path_and_context_manager():
    """Verify PcapStreamReader operates on disk file paths and manages file handles cleanly."""
    ip = dpkt.ip.IP(
        p=17,
        src=b"\x0a\x01\x02\x03",
        dst=b"\x0a\x04\x05\x06",
        data=dpkt.udp.UDP(sport=5000, dport=6000, data=b"test_path")
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)

    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        writer = dpkt.pcap.Writer(tmp)
        writer.writepkt(eth, ts=1700000012.0)

    try:
        with PcapStreamReader(tmp_path) as reader:
            packets = list(reader.read_packets())
            assert len(packets) == 1
            assert packets[0].src_ip == "10.1.2.3"
            assert reader.diagnostics.capture_duration_seconds == 0.0

        # Verify underlying file handle was closed upon context manager exit
        assert reader._file_obj.closed is True
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


# =============================================================================
# 8. Empty Captures, Malformed Headers, & Truncated Containers
# =============================================================================

def test_empty_valid_pcap_and_pcapng_captures():
    """Verify valid PCAP and PCAPNG headers containing zero packets yield 0 packets cleanly."""
    # Empty classic PCAP (24-byte global header only)
    pcap_buf = _create_synthetic_pcap_stream([])
    with PcapStreamReader(pcap_buf) as reader:
        packets = list(reader.read_packets())
    assert packets == []
    assert reader.diagnostics.format == "pcap"
    assert reader.diagnostics.total_packets_read == 0
    assert reader.diagnostics.capture_duration_seconds == 0.0
    assert reader.diagnostics.stream_truncated is False

    # Empty PCAPNG (SHB + IDB, zero EPBs)
    shb = dpkt.pcapng.SectionHeaderBlock()
    idb = dpkt.pcapng.InterfaceDescriptionBlock(linktype=DLT_EN10MB)
    pcapng_buf = io.BytesIO(bytes(shb) + bytes(idb))
    with PcapStreamReader(pcapng_buf) as reader:
        packets = list(reader.read_packets())
    assert packets == []
    assert reader.diagnostics.format == "pcapng"
    assert reader.diagnostics.total_packets_read == 0
    assert reader.diagnostics.capture_duration_seconds == 0.0


def test_malformed_pcap_and_pcapng_headers():
    """Verify truncated/corrupted PCAP and PCAPNG container headers raise InvalidPcapHeaderError."""
    # Truncated classic PCAP global header (valid magic, only 10 bytes)
    with pytest.raises(InvalidPcapHeaderError):
        PcapStreamReader(io.BytesIO(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00"))

    # PCAPNG with bad Byte-Order Magic
    bad_bom_shb = struct.pack(">IIIIHHqI", 0x0A0D0D0A, 28, 0xDEADBEEF, 1, 0, 0, 0, 28)
    with pytest.raises(InvalidPcapHeaderError):
        PcapStreamReader(io.BytesIO(bad_bom_shb))

    # PCAPNG missing mandatory IDB
    shb_only = bytes(dpkt.pcapng.SectionHeaderBlock())
    with pytest.raises(InvalidPcapHeaderError):
        PcapStreamReader(io.BytesIO(shb_only))


def test_truncated_container_records_handled_safely():
    """Verify captures truncated mid-packet-header or mid-PCAPNG-block stop cleanly without crashing."""
    ip = dpkt.ip.IP(
        p=6,
        src=b"\x0a\x00\x00\x01",
        dst=b"\x0a\x00\x00\x02",
        data=dpkt.tcp.TCP(sport=80, dport=443, flags=2, win=1024)
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)

    # Case 1: Classic PCAP with 1 valid packet + 4 trailing truncated bytes of next packet header
    pcap_buf = _create_synthetic_pcap_stream([(eth, 1700000100.0)])
    truncated_pcap = io.BytesIO(pcap_buf.getvalue() + b"\x01\x02\x03\x04")
    with PcapStreamReader(truncated_pcap) as reader:
        packets = list(reader.read_packets())
    assert len(packets) == 1
    assert reader.diagnostics.stream_truncated is True
    assert reader.diagnostics.corrupted_packets_dropped == 1
    assert len(reader.diagnostics.warnings) == 1

    # Case 2: PCAPNG with 1 valid EPB + truncated second EPB
    pcapng_buf = _create_synthetic_pcapng_stream([(eth, 1700000100.0), (eth, 1700000101.0)])
    truncated_pcapng = io.BytesIO(pcapng_buf.getvalue()[:-12])
    with PcapStreamReader(truncated_pcapng) as reader:
        packets = list(reader.read_packets())
    assert len(packets) == 1
    assert reader.diagnostics.stream_truncated is True
    assert reader.diagnostics.corrupted_packets_dropped == 1


def test_truncated_l4_and_invalid_ip_total_len():
    """Verify packets with truncated TCP headers or invalid IP total_len < IHL drop cleanly."""
    # Valid packet + TCP truncated to 8 bytes + invalid IP total_len=10
    eth_valid = dpkt.ethernet.Ethernet(
        type=0x0800,
        data=dpkt.ip.IP(
            p=6,
            src=b"\x0a\x00\x00\x01",
            dst=b"\x0a\x00\x00\x02",
            data=dpkt.tcp.TCP(sport=10, dport=20, flags=2)
        )
    )
    truncated_tcp_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 6, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02") + b"\x00" * 8
    eth_trunc_tcp = b"\x00" * 12 + b"\x08\x00" + truncated_tcp_ip

    bad_totlen_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 10, 1, 0, 64, 47, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02") + b"\x00" * 12
    eth_bad_totlen = b"\x00" * 12 + b"\x08\x00" + bad_totlen_ip

    stream = _create_synthetic_pcap_stream([
        (eth_valid, 1.0),
        (eth_trunc_tcp, 2.0),
        (eth_bad_totlen, 3.0),
    ])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    assert reader.diagnostics.corrupted_packets_dropped == 2


# =============================================================================
# 9. Mixed IPv4/IPv6, QinQ VLAN, Unsupported L4 & Non-IP Tests
# =============================================================================

def test_mixed_ipv4_ipv6_qinq_and_other_protocols():
    """Verify stacked QinQ VLAN, mixed IPv4/IPv6, ARP, and unsupported L4 protocols."""
    ipv4_pkt = dpkt.ip.IP(
        p=6,
        src=b"\x0a\x00\x00\x01",
        dst=b"\x0a\x00\x00\x02",
        data=dpkt.tcp.TCP(sport=1234, dport=80, flags=2)
    )
    # Double-tagged 802.1ad QinQ -> 802.1Q -> IPv4
    qinq_eth = (
        b"\x00" * 12 +
        b"\x88\xa8\x00\x0a" +  # Outer S-VLAN
        b"\x81\x00\x00\x14" +  # Inner C-VLAN
        b"\x08\x00" + bytes(ipv4_pkt)
    )
    # IPv6 packet
    ipv6_eth = dpkt.ethernet.Ethernet(
        type=0x86DD,
        data=b"\x60\x00\x00\x00\x00\x14\x06\x40" + (b"\x00" * 32) + (b"\x00" * 20)
    )
    # Non-IP ARP packet (EtherType 0x0806)
    arp_eth = b"\xff" * 6 + b"\x00" * 6 + b"\x08\x06" + b"\x00" * 28
    # Unsupported L4 protocol (GRE = 47)
    gre_ip = dpkt.ethernet.Ethernet(
        type=0x0800,
        data=dpkt.ip.IP(p=47, src=b"\x01\x01\x01\x01", dst=b"\x02\x02\x02\x02", data=b"\x00" * 12)
    )

    stream = _create_synthetic_pcap_stream([
        (qinq_eth, 10.0),
        (ipv6_eth, 11.0),
        (arp_eth, 12.0),
        (gre_ip, 13.0),
    ])
    with PcapStreamReader(stream) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 1
    assert packets[0].src_ip == "10.0.0.1"
    assert reader.diagnostics.total_packets_read == 4
    assert reader.diagnostics.ipv4_packets_parsed == 1
    assert reader.diagnostics.ipv6_packets_filtered == 1
    assert reader.diagnostics.non_ip_packets_skipped == 1
    assert reader.diagnostics.unsupported_l4_protocol == 1


# =============================================================================
# 10. Timestamp Preservation & Incremental Streaming Tests
# =============================================================================

def test_timestamp_preservation_and_nanosecond_pcap():
    """Verify timestamp precision across microsecond, nanosecond PCAP, and duration computation."""
    ip = dpkt.ip.IP(
        p=17,
        src=b"\x0a\x00\x00\x01",
        dst=b"\x0a\x00\x00\x02",
        data=dpkt.udp.UDP(sport=500, dport=500, data=b"ts")
    )
    eth_bytes = bytes(dpkt.ethernet.Ethernet(type=0x0800, data=ip))

    # Build a nanosecond-resolution little-endian PCAP (magic 0xa1b23c4d LE -> \x4d\x3c\xb2\xa1)
    buf = io.BytesIO()
    # Global header: magic(I), v_major(H), v_minor(H), thiszone(i), sigfigs(I), snaplen(I), linktype(I)
    buf.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, DLT_EN10MB))
    # Packet 1: sec=1700000000, nsec=125000000 (.125s)
    buf.write(struct.pack("<IIII", 1700000000, 125000000, len(eth_bytes), len(eth_bytes)))
    buf.write(eth_bytes)
    # Packet 2: sec=1700000005, nsec=625000000 (.625s)
    buf.write(struct.pack("<IIII", 1700000005, 625000000, len(eth_bytes), len(eth_bytes)))
    buf.write(eth_bytes)
    buf.seek(0)

    with PcapStreamReader(buf) as reader:
        packets = list(reader.read_packets())

    assert len(packets) == 2
    assert packets[0].timestamp == pytest.approx(1700000000.125, abs=1e-6)
    assert packets[1].timestamp == pytest.approx(1700000005.625, abs=1e-6)
    assert reader.diagnostics.first_timestamp == pytest.approx(1700000000.125, abs=1e-6)
    assert reader.diagnostics.last_timestamp == pytest.approx(1700000005.625, abs=1e-6)
    assert reader.diagnostics.capture_duration_seconds == pytest.approx(5.5, abs=1e-6)


def test_incremental_streaming_does_not_load_entire_file():
    """Verify read_packets() yields incrementally without reading the rest of the stream upfront."""
    class TrackingBytesIO(io.BytesIO):
        def __init__(self, initial_bytes: bytes):
            super().__init__(initial_bytes)
            self.max_pos_read = 0

        def read(self, size=-1):
            data = super().read(size)
            self.max_pos_read = max(self.max_pos_read, self.tell())
            return data

    ip = dpkt.ip.IP(
        p=6,
        src=b"\x0a\x00\x00\x01",
        dst=b"\x0a\x00\x00\x02",
        data=dpkt.tcp.TCP(sport=1000, dport=2000, flags=2, data=b"X" * 200)
    )
    eth = dpkt.ethernet.Ethernet(type=0x0800, data=ip)
    raw_pcap = _create_synthetic_pcap_stream([(eth, 100.0 + i) for i in range(50)]).getvalue()

    tracked_stream = TrackingBytesIO(raw_pcap)
    with PcapStreamReader(tracked_stream) as reader:
        gen = reader.read_packets()
        first_pkt = next(gen)
        assert first_pkt.timestamp == 100.0
        # After reading 1 packet out of 50, stream read position must be well below half the capture
        assert tracked_stream.max_pos_read < len(raw_pcap) // 5
        assert reader.diagnostics.total_packets_read == 1

        # Consuming remaining packets finishes reading the stream
        rest = list(gen)
        assert len(rest) == 49
        assert reader.diagnostics.total_packets_read == 50
