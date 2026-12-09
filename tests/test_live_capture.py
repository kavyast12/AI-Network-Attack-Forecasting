"""
Test Suite for Windows Live Wi-Fi Packet Capture (Task 4B).

Covers:
- Shared raw-packet decoder parity in pcap_parser.decode_raw_packet()
- Windows 64-bit ctypes ABI sizing for Npcap structures and live Npcap DLL availability checks
- Wi-Fi interface discovery, GUID/friendly-name correlation, and selection priorities
- Live packet streaming to ParsedPacket, link-type rejection (SLL2 / raw 802.11), and privacy
- Read timeouts, thread-safe graceful stop()/pcap_breakloop(), and mid-stream error cleanup
- End-to-end pipeline integration with FlowAssembler, PacketFeatureExtractor, and DetectionService
"""

import ctypes
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import dpkt
import pytest

from src.app.services import DetectionService
from src.config import Config
from src.ingestion.flow_assembler import (
    EXPECTED_FEATURE_NAMES,
    FlowAssembler,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_SYN,
)
from src.ingestion.live_capture import (
    CaptureSessionError,
    DLT_IEEE802_11,
    DLT_IEEE802_11_RADIO,
    IF_TYPE_ETHERNET_CSMACD,
    IF_TYPE_IEEE80211,
    IF_TYPE_SOFTWARE_LOOPBACK,
    InterfaceAccessError,
    InterfaceNotFoundError,
    NPCAP_DLL_DIR,
    NpcapCtypesBackend,
    NpcapLiveReader,
    NpcapNotAvailableError,
    PCAP_IF_LOOPBACK,
    PCAP_IF_RUNNING,
    PCAP_IF_UP,
    PCAP_NEXT_EX_BREAKLOOP,
    PCAP_NEXT_EX_ERROR,
    PCAP_NEXT_EX_PACKET,
    PCAP_NEXT_EX_TIMEOUT,
    PcapPkthdr,
    PcapStat,
    RawCapturedFrame,
    RawPcapDevice,
    UnsupportedLiveLinkTypeError,
    WindowsAdapterMeta,
    WindowsTimeval,
    list_capture_interfaces,
    select_wifi_interface,
)
from src.ingestion.packet_feature_extractor import PacketFeatureExtractor
from src.ingestion.pcap_parser import (
    DLT_EN10MB,
    DLT_LINUX_SLL2,
    PcapDiagnostics,
    decode_raw_packet,
)


# =============================================================================
# Mock Capture Backend & Frame Builders
# =============================================================================

class MockLiveBackend:
    """Deterministic in-memory Npcap backend for hardware-independent testing."""

    def __init__(
        self,
        devices: Optional[List[RawPcapDevice]] = None,
        win_adapters: Optional[Dict[str, WindowsAdapterMeta]] = None,
        scripted_reads: Optional[List[Tuple[int, Optional[RawCapturedFrame], Optional[str]]]] = None,
        link_type: int = DLT_EN10MB,
        open_warnings: Optional[List[str]] = None,
        open_error: Optional[Exception] = None,
        stats_result: Optional[Tuple[int, int, int]] = (0, 0, 0),
        block_on_empty: bool = False,
    ):
        self.devices = devices or []
        self.win_adapters = win_adapters or {}
        self.scripted_reads = list(scripted_reads or [])
        self.link_type = link_type
        self.open_warnings = list(open_warnings or [])
        self.open_error = open_error
        self.stats_result = stats_result
        self.block_on_empty = block_on_empty

        self.opened_calls: List[Dict[str, Any]] = []
        self.closed_handles: List[Any] = []
        self.breakloop_calls: int = 0
        self._broken = threading.Event()
        self._read_idx = 0

    def get_version(self) -> str:
        return "Npcap version 1.90 (mock)"

    def list_devices(self) -> List[RawPcapDevice]:
        return list(self.devices)

    def list_windows_adapters(self) -> Dict[str, WindowsAdapterMeta]:
        return dict(self.win_adapters)

    def open_capture(
        self,
        device_name: str,
        snaplen: int,
        promiscuous: bool,
        timeout_ms: int,
        buffer_size_bytes: int,
        bpf_filter: Optional[str],
    ) -> Tuple[Any, int, List[str]]:
        self.opened_calls.append(
            {
                "device_name": device_name,
                "snaplen": snaplen,
                "promiscuous": promiscuous,
                "timeout_ms": timeout_ms,
                "buffer_size_bytes": buffer_size_bytes,
                "bpf_filter": bpf_filter,
            }
        )
        if self.open_error is not None:
            raise self.open_error
        return "MOCK_HANDLE_1", self.link_type, list(self.open_warnings)

    def next_packet(self, handle: Any) -> Tuple[int, Optional[RawCapturedFrame], Optional[str]]:
        if self._broken.is_set():
            return PCAP_NEXT_EX_BREAKLOOP, None, None

        if self._read_idx < len(self.scripted_reads):
            item = self.scripted_reads[self._read_idx]
            self._read_idx += 1
            return item

        if self.block_on_empty:
            self._broken.wait(timeout=2.0)
            return (PCAP_NEXT_EX_BREAKLOOP, None, None) if self._broken.is_set() else (PCAP_NEXT_EX_TIMEOUT, None, None)

        return PCAP_NEXT_EX_TIMEOUT, None, None

    def breakloop(self, handle: Any) -> None:
        self.breakloop_calls += 1
        self._broken.set()

    def get_stats(self, handle: Any) -> Optional[Tuple[int, int, int]]:
        return self.stats_result

    def close_capture(self, handle: Any) -> None:
        self.closed_handles.append(handle)


def _realistic_windows_devices() -> Tuple[List[RawPcapDevice], Dict[str, WindowsAdapterMeta]]:
    vpn_guid = "{878E45A5-4789-4CE3-98A1-C9A5AEE72213}"
    v1_guid = "{58B81C7F-576C-479F-B603-884A8CE0126C}"
    wifi_guid = "{BBD74FA2-D882-44C9-B77A-10954B0C70BC}"
    eth_guid = "{2C57043B-6B78-43E1-A6B6-AE9AD274BD7E}"

    devices = [
        RawPcapDevice(
            name=r"\Device\NPF_Loopback",
            description="Adapter for loopback traffic capture",
            flags=PCAP_IF_LOOPBACK | PCAP_IF_UP | PCAP_IF_RUNNING,
            ipv4_addresses=("127.0.0.1",),
            ipv4_subnets=("127.0.0.0/8",),
        ),
        RawPcapDevice(
            name=rf"\Device\NPF_{vpn_guid}",
            description="TAP-Windows Adapter V9",
            flags=0,
        ),
        RawPcapDevice(
            name=rf"\Device\NPF_{v1_guid}",
            description="Microsoft Wi-Fi Direct Virtual Adapter",
            flags=0,
        ),
        RawPcapDevice(
            name=rf"\Device\NPF_{eth_guid}",
            description="Realtek PCIe GbE Family Controller",
            flags=0,
        ),
        RawPcapDevice(
            name=rf"\Device\NPF_{wifi_guid}",
            description="Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter",
            flags=PCAP_IF_UP | PCAP_IF_RUNNING,
            ipv4_addresses=("10.201.6.36",),
            ipv4_subnets=("10.201.6.0/24",),
        ),
    ]
    win_meta = {
        vpn_guid: WindowsAdapterMeta(vpn_guid, "McAfee VPN", "TAP-Windows Adapter V9", 53, 2),
        v1_guid: WindowsAdapterMeta(v1_guid, "Local Area Connection* 1", "Microsoft Wi-Fi Direct Virtual Adapter", IF_TYPE_IEEE80211, 2),
        eth_guid: WindowsAdapterMeta(eth_guid, "Ethernet", "Realtek PCIe GbE Family Controller", IF_TYPE_ETHERNET_CSMACD, 2),
        wifi_guid: WindowsAdapterMeta(wifi_guid, "Wi-Fi", "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter", IF_TYPE_IEEE80211, 1),
    }
    return devices, win_meta


def _eth_tcp_frame(
    src_ip: bytes = b"\x0a\xc9\x06\x24",  # 10.201.6.36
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


def _eth_udp_frame(
    src_ip: bytes = b"\x0a\xc9\x06\x24",
    dst_ip: bytes = b"\x08\x08\x08\x08",
    sport: int = 5353,
    dport: int = 53,
    payload: bytes = b"\x12\x34\x01\x00\x00\x01\x00\x00",
) -> bytes:
    udp = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    ip = dpkt.ip.IP(p=17, src=src_ip, dst=dst_ip, data=udp)
    return bytes(dpkt.ethernet.Ethernet(type=0x0800, data=ip))


# =============================================================================
# 1. Shared Decoder & Windows ABI Tests
# =============================================================================

def test_shared_decode_raw_packet_parity_and_conservation():
    """Verify decode_raw_packet handles Ethernet IPv4/IPv6/ARP/corrupt frames accurately."""
    diag = PcapDiagnostics(format="npcap_live", link_type=DLT_EN10MB)

    tcp_bytes = _eth_tcp_frame(flags=TCP_PSH | TCP_ACK, payload=b"LIVE_SECRET_BODY")
    ipv6_bytes = bytes(
        dpkt.ethernet.Ethernet(
            type=0x86DD,
            data=b"\x60\x00\x00\x00\x00\x14\x06\x40" + b"\x00" * 52,
        )
    )
    arp_bytes = b"\xff" * 6 + b"\x00" * 6 + b"\x08\x06" + b"\x00" * 28
    corrupt_bytes = b"\x00\x01\x02"

    pkt1 = decode_raw_packet(100.0, tcp_bytes, DLT_EN10MB, diag)
    pkt2 = decode_raw_packet(101.0, ipv6_bytes, DLT_EN10MB, diag)
    pkt3 = decode_raw_packet(102.0, arp_bytes, DLT_EN10MB, diag)
    pkt4 = decode_raw_packet(103.0, corrupt_bytes, DLT_EN10MB, diag)

    assert pkt1 is not None
    assert pkt1.src_ip == "10.201.6.36"
    assert pkt1.payload_len == len(b"LIVE_SECRET_BODY")
    assert pkt1.payload_entropy > 0.0
    assert "LIVE_SECRET_BODY" not in repr(pkt1)
    assert pkt2 is None
    assert pkt3 is None
    assert pkt4 is None

    assert diag.total_packets_read == 4
    assert diag.ipv4_packets_parsed == 1
    assert diag.ipv6_packets_filtered == 1
    assert diag.non_ip_packets_skipped == 1
    assert diag.corrupted_packets_dropped == 1
    assert diag.capture_duration_seconds == pytest.approx(3.0)


def test_windows_ctypes_abi_sizes_and_unavailable_guard(monkeypatch):
    """Verify Windows LLP64 Npcap struct sizes and safe guard when Npcap is absent."""
    assert ctypes.sizeof(WindowsTimeval) == 8
    assert ctypes.sizeof(PcapPkthdr) == 16
    assert ctypes.sizeof(PcapStat) == 12

    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(NpcapNotAvailableError):
        NpcapCtypesBackend()


@pytest.mark.skipif(
    sys.platform != "win32" or not NPCAP_DLL_DIR.exists(),
    reason="Requires Windows host with Npcap DLL directory present",
)
def test_real_npcap_version_and_enumeration_smoke():
    """Verify real wpcap.dll + iphlpapi.dll enumeration runs without crashing on Windows."""
    backend = NpcapCtypesBackend()
    version = backend.get_version()
    assert "Npcap" in version

    interfaces = list_capture_interfaces(backend=backend)
    assert isinstance(interfaces, list)
    assert len(interfaces) >= 1
    # Ensure Windows adapter correlation succeeds cleanly
    win_adapters = backend.list_windows_adapters()
    assert isinstance(win_adapters, dict)


# =============================================================================
# 2. Interface Discovery & Wi-Fi Selection Tests
# =============================================================================

def test_list_and_auto_select_wifi_interface():
    """Verify active physical Wi-Fi adapter is selected over loopback, VPN, Ethernet, and Wi-Fi Direct."""
    devices, win_meta = _realistic_windows_devices()
    backend = MockLiveBackend(devices=devices, win_adapters=win_meta)

    listed = list_capture_interfaces(backend=backend)
    assert len(listed) == 5

    selected = select_wifi_interface(backend=backend)
    assert selected.friendly_name == "Wi-Fi"
    assert "Realtek RTL8852BE" in selected.description
    assert selected.name == r"\Device\NPF_{BBD74FA2-D882-44C9-B77A-10954B0C70BC}"
    assert selected.is_wifi is True
    assert selected.is_virtual is False
    assert selected.ipv4_addresses == ("10.201.6.36",)
    assert selected.ipv4_subnets == ("10.201.6.0/24",)

    # Explicit selection by friendly name, GUID, and description substring
    assert select_wifi_interface("Wi-Fi", backend=backend).name == selected.name
    assert select_wifi_interface("{bbd74fa2-d882-44c9-b77a-10954b0c70bc}", backend=backend).name == selected.name
    assert select_wifi_interface("RTL8852BE", backend=backend).name == selected.name


def test_interface_selection_error_cases():
    """Verify informative errors for missing Wi-Fi, disconnected Wi-Fi, and unknown selectors."""
    # Only loopback exposed (e.g., restricted sandbox)
    loop_only = MockLiveBackend(
        devices=[
            RawPcapDevice(
                name=r"\Device\NPF_Loopback",
                description="Adapter for loopback traffic capture",
                flags=PCAP_IF_LOOPBACK | PCAP_IF_UP | PCAP_IF_RUNNING,
                ipv4_addresses=("127.0.0.1",),
            )
        ]
    )
    with pytest.raises(InterfaceNotFoundError, match="NPF_Loopback"):
        select_wifi_interface(backend=loop_only)

    # Disconnected Wi-Fi
    disconnected_wifi = MockLiveBackend(
        devices=[
            RawPcapDevice(
                name=r"\Device\NPF_{11111111-1111-1111-1111-111111111111}",
                description="Realtek WiFi 6 Adapter",
                flags=0,
            )
        ],
        win_adapters={
            "{11111111-1111-1111-1111-111111111111}": WindowsAdapterMeta(
                "{11111111-1111-1111-1111-111111111111}",
                "Wi-Fi",
                "Realtek WiFi 6 Adapter",
                IF_TYPE_IEEE80211,
                2,
            )
        },
    )
    with pytest.raises(InterfaceAccessError, match="disconnected"):
        select_wifi_interface(backend=disconnected_wifi)

    # Unknown explicit name & blank string
    devices, win_meta = _realistic_windows_devices()
    backend = MockLiveBackend(devices=devices, win_adapters=win_meta)
    with pytest.raises(InterfaceNotFoundError, match="eth99"):
        select_wifi_interface("eth99", backend=backend)
    with pytest.raises(ValueError):
        select_wifi_interface("   ", backend=backend)


# =============================================================================
# 3. Live Streaming, Link-Type Rejection, Timeouts, Shutdown & Error Handling
# =============================================================================

def test_live_reader_streams_parsed_packets_with_timeouts_and_privacy():
    """Verify live streaming tolerates timeouts, skips non-IPv4, yields ParsedPackets, and leaks zero payloads."""
    devices, win_meta = _realistic_windows_devices()
    secret = b"SUPER_SECRET_WIFI_CREDENTIALS_TOKEN"
    scripted = [
        (PCAP_NEXT_EX_TIMEOUT, None, None),
        (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000000.1, _eth_tcp_frame(flags=TCP_SYN)), None),
        (PCAP_NEXT_EX_TIMEOUT, None, None),
        (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000000.2, _eth_tcp_frame(flags=TCP_PSH | TCP_ACK, payload=secret)), None),
        (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000000.3, _eth_udp_frame()), None),
        (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000000.4, b"\xff" * 6 + b"\x00" * 6 + b"\x08\x06" + b"\x00" * 28), None),
    ]
    backend = MockLiveBackend(
        devices=devices,
        win_adapters=win_meta,
        scripted_reads=scripted,
        open_warnings=["Promiscuous mode warning"],
        stats_result=(4, 0, 0),
    )

    with NpcapLiveReader(bpf_filter="ip", backend=backend) as reader:
        packets = list(reader.read_packets(max_packets=4))

    assert len(packets) == 3
    assert packets[0].protocol == 6 and packets[0].payload_len == 0
    assert packets[1].protocol == 6 and packets[1].payload_len == len(secret)
    assert packets[2].protocol == 17 and packets[2].dst_port == 53

    # Privacy guarantee
    for pkt in packets:
        assert not hasattr(pkt, "payload")
        assert not hasattr(pkt, "data")
        assert "SUPER_SECRET" not in repr(pkt)

    diag = reader.diagnostics
    assert diag.timeouts_observed == 2
    assert diag.packets_yielded == 3
    assert diag.packet_diagnostics.total_packets_read == 4
    assert diag.packet_diagnostics.non_ip_packets_skipped == 1
    assert diag.kernel_packets_received == 4
    assert diag.stop_reason == "max_packets_reached"
    assert "Promiscuous mode warning" in diag.warnings
    assert backend.opened_calls[0]["promiscuous"] is False
    assert backend.opened_calls[0]["bpf_filter"] == "ip"
    assert len(backend.closed_handles) == 1

    # Re-closing is idempotent; reading after close fails safely
    reader.close()
    assert len(backend.closed_handles) == 1
    with pytest.raises(CaptureSessionError, match="closed"):
        list(reader.read_packets())


@pytest.mark.parametrize("bad_dlt", [DLT_LINUX_SLL2, DLT_IEEE802_11, DLT_IEEE802_11_RADIO, 999])
def test_unsupported_live_link_types_rejected_and_closed(bad_dlt):
    """Verify unsupported link types raise UnsupportedLiveLinkTypeError and close open handle."""
    devices, win_meta = _realistic_windows_devices()
    backend = MockLiveBackend(devices=devices, win_adapters=win_meta, link_type=bad_dlt)

    with pytest.raises(UnsupportedLiveLinkTypeError):
        NpcapLiveReader(backend=backend)

    assert len(backend.closed_handles) == 1


def test_graceful_concurrent_stop_breakloop():
    """Verify calling stop() from another thread triggers pcap_breakloop and exits cleanly."""
    devices, win_meta = _realistic_windows_devices()
    backend = MockLiveBackend(
        devices=devices,
        win_adapters=win_meta,
        scripted_reads=[
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000001.0, _eth_tcp_frame(flags=TCP_SYN)), None),
        ],
        block_on_empty=True,
        stats_result=(1, 0, 0),
    )

    received = []
    with NpcapLiveReader(backend=backend) as reader:
        def stopper():
            time.sleep(0.05)
            reader.stop(reason="user_cancelled")

        t = threading.Thread(target=stopper, daemon=True)
        t.start()
        for pkt in reader.read_packets():
            received.append(pkt)
        t.join(timeout=2.0)

    assert len(received) == 1
    assert backend.breakloop_calls >= 1
    assert reader.diagnostics.stopped_by_user is True
    assert reader.diagnostics.stop_reason == "user_cancelled"
    assert len(backend.closed_handles) == 1


def test_mid_capture_device_error_closes_handle():
    """Verify pcap_next_ex error (-1) closes handle via context manager and raises CaptureSessionError."""
    devices, win_meta = _realistic_windows_devices()
    backend = MockLiveBackend(
        devices=devices,
        win_adapters=win_meta,
        scripted_reads=[
            (PCAP_NEXT_EX_PACKET, RawCapturedFrame(1700000001.0, _eth_tcp_frame(flags=TCP_SYN)), None),
            (PCAP_NEXT_EX_ERROR, None, "Adapter removed"),
        ],
    )

    collected = []
    with pytest.raises(CaptureSessionError, match="Adapter removed"):
        with NpcapLiveReader(backend=backend) as reader:
            for pkt in reader.read_packets():
                collected.append(pkt)

    assert len(collected) == 1
    assert len(backend.closed_handles) == 1


# =============================================================================
# 4. End-to-End Integration: Live Wi-Fi -> FlowAssembler + PacketFeatureExtractor + DetectionService
# =============================================================================

def test_live_wifi_end_to_end_pipeline_integration():
    """
    Verify live Wi-Fi ParsedPackets flow cleanly into PacketFeatureExtractor,
    FlowAssembler (exact 70 features), and DetectionService without payload leakage.
    """
    devices, win_meta = _realistic_windows_devices()
    wifi_ip_bytes = b"\x0a\xc9\x06\x24"  # 10.201.6.36
    remote_ip_bytes = b"\x5d\xb8\xd8\x22"  # 93.184.216.34

    scripted = [
        (
            PCAP_NEXT_EX_PACKET,
            RawCapturedFrame(
                1700000100.000,
                _eth_tcp_frame(src_ip=wifi_ip_bytes, dst_ip=remote_ip_bytes, sport=55000, dport=443, flags=TCP_SYN),
            ),
            None,
        ),
        (
            PCAP_NEXT_EX_PACKET,
            RawCapturedFrame(
                1700000100.020,
                _eth_tcp_frame(src_ip=remote_ip_bytes, dst_ip=wifi_ip_bytes, sport=443, dport=55000, flags=TCP_SYN | TCP_ACK),
            ),
            None,
        ),
        (
            PCAP_NEXT_EX_PACKET,
            RawCapturedFrame(
                1700000100.040,
                _eth_tcp_frame(
                    src_ip=wifi_ip_bytes,
                    dst_ip=remote_ip_bytes,
                    sport=55000,
                    dport=443,
                    flags=TCP_PSH | TCP_ACK,
                    payload=b"GET /api/status HTTP/1.1\r\n\r\n",
                ),
            ),
            None,
        ),
        (
            PCAP_NEXT_EX_PACKET,
            RawCapturedFrame(
                1700000100.060,
                _eth_tcp_frame(src_ip=wifi_ip_bytes, dst_ip=remote_ip_bytes, sport=55000, dport=443, flags=TCP_FIN | TCP_ACK),
            ),
            None,
        ),
        (
            PCAP_NEXT_EX_PACKET,
            RawCapturedFrame(
                1700000100.080,
                _eth_tcp_frame(src_ip=remote_ip_bytes, dst_ip=wifi_ip_bytes, sport=443, dport=55000, flags=TCP_FIN | TCP_ACK),
            ),
            None,
        ),
        (
            PCAP_NEXT_EX_PACKET,
            RawCapturedFrame(
                1700000100.090,
                _eth_tcp_frame(src_ip=wifi_ip_bytes, dst_ip=remote_ip_bytes, sport=55000, dport=443, flags=TCP_ACK),
            ),
            None,
        ),
    ]

    backend = MockLiveBackend(devices=devices, win_adapters=win_meta, scripted_reads=scripted)
    assembler = FlowAssembler()

    with NpcapLiveReader(backend=backend) as reader:
        pkt_extractor = PacketFeatureExtractor(
            local_ips=reader.interface_info.ipv4_addresses,
            local_subnets=reader.interface_info.ipv4_subnets,
        )
        assembled_flows = []
        for pkt in reader.read_packets(max_packets=6):
            pkt_extractor.process_packet(pkt)
            assembled_flows.extend(assembler.process_packet(pkt))
        assembled_flows.extend(assembler.flush())

    pkt_snap = pkt_extractor.snapshot()
    assert pkt_snap["packet_count"] == 6
    assert pkt_snap["direction_configured"] is True
    assert pkt_snap["outgoing_packet_count"] == 4
    assert pkt_snap["incoming_packet_count"] == 2
    assert pkt_snap["tcp_packet_count"] == 6
    assert pkt_snap["payload_bytes_total"] == len(b"GET /api/status HTTP/1.1\r\n\r\n")

    assert len(assembled_flows) == 1
    flow = assembled_flows[0]
    assert flow.metadata["termination_reason"] == "tcp_fin"
    assert list(flow.features.keys()) == list(EXPECTED_FEATURE_NAMES)

    # Verify DetectionService scores the live-assembled flow dictionary cleanly
    service = DetectionService(config=Config())
    assert service.is_ready()
    result, status_code = service.detect_flows({"flows": [flow.features]})
    assert status_code == 200
    assert result["status"] == "success"
    assert len(result["predictions"]) == 1
    assert "GET /api/status" not in repr(result)
