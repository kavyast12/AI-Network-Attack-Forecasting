"""
Streaming PCAP and PCAPNG Packet Parser.

Phase 1 Ingestion Subsystem for SIH26153:
- Automatically detects and decodes classic Libpcap (.pcap) and PCAP Next Generation (.pcapng)
- Streams packets sequentially via generator pattern to bound memory consumption
- Validates link-layer types (Ethernet, 802.1Q VLAN, Linux Cooked v1, BSD Loopback, Raw IP)
- Explicitly rejects Linux Cooked v2 (SLL2) and mixed-interface PCAPNG files
- Decodes IPv4 TCP, UDP, and ICMP frames
- Excludes IPv6 and non-initial fragments with explicit diagnostic counters
- Ephemeral payload handling: computes in-flight Shannon entropy H(B) in [0.0, 8.0];
  raw packet payload bytes are NEVER retained, persisted, or yielded outside this parser.
"""

import math
import socket
import struct
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import BinaryIO, Dict, Generator, List, Optional, Tuple, Union

import dpkt


# =============================================================================
# Custom Ingestion Exceptions
# =============================================================================

class PcapParserError(Exception):
    """Base exception for all PCAP/PCAPNG ingestion failures."""
    pass


class InvalidPcapHeaderError(PcapParserError):
    """Raised when file signature, magic bytes, or container headers are malformed."""
    pass


class UnsupportedLinkTypeError(PcapParserError):
    """Raised when capture link-layer is unsupported or conflicting across interfaces."""
    pass


class CorruptedPacketError(PcapParserError):
    """Raised when an unrecoverable packet framing anomaly is encountered."""
    pass


# =============================================================================
# Supported Data Link Types & Magic Constants
# =============================================================================

# PCAP Magic Bytes
MAGIC_PCAP_BE = b"\xa1\xb2\xc3\xd4"
MAGIC_PCAP_LE = b"\xd4\xc3\xb2\xa1"
MAGIC_PCAP_NANO_BE = b"\xa1\xb2\x3c\x4d"
MAGIC_PCAP_NANO_LE = b"\x4d\x3c\xb2\xa1"

# PCAPNG Magic Bytes (Section Header Block)
MAGIC_PCAPNG = b"\x0a\x0d\x0d\x0a"

# Link-Layer Constants
DLT_NULL = 0             # BSD Loopback
DLT_EN10MB = 1           # Ethernet (10/100/1000 Mbps)
DLT_RAW = 12             # Raw IPv4 / IPv6
DLT_RAW_ALT = 101        # Alternative Raw IP
DLT_LOOP = 108           # OpenBSD Loopback
DLT_LINUX_SLL = 113      # Linux Cooked v1
DLT_LINUX_SLL2 = 276     # Linux Cooked v2 (Unsupported in Phase 1)

SUPPORTED_LINK_TYPES: Dict[int, str] = {
    DLT_EN10MB: "DLT_EN10MB (Ethernet)",
    DLT_LINUX_SLL: "DLT_LINUX_SLL (Linux Cooked v1)",
    DLT_NULL: "DLT_NULL (BSD Loopback)",
    DLT_LOOP: "DLT_LOOP (OpenBSD Loopback)",
    DLT_RAW: "DLT_RAW (Raw IP)",
    DLT_RAW_ALT: "DLT_RAW (Raw IP)",
}

# EtherTypes
ETH_TYPE_IP = 0x0800
ETH_TYPE_IP6 = 0x86DD
ETH_TYPE_8021Q = 0x8100
ETH_TYPE_QINQ = 0x88A8

# IP Protocols
IP_PROTO_ICMP = 1
IP_PROTO_TCP = 6
IP_PROTO_UDP = 17


# =============================================================================
# Data Structures
# =============================================================================

@dataclass(frozen=True, slots=True)
class ParsedPacket:
    """
    Normalized, decoupled packet representation.
    CRITICAL PRIVACY GUARANTEE: Does NOT store or expose raw application payload bytes.
    Only statistical scalars (payload length, Shannon entropy) and header fields are retained.
    """
    timestamp: float         # Epoch seconds with microsecond resolution (float)
    src_ip: str              # Standard dotted-decimal IPv4 string
    dst_ip: str              # Standard dotted-decimal IPv4 string
    src_port: int            # TCP/UDP source port, or 0 for ICMP
    dst_port: int            # TCP/UDP destination port, or 0 for ICMP
    protocol: int            # IP protocol number: 6 (TCP), 17 (UDP), 1 (ICMP)
    ip_len: int              # Total IP length from header (ip.len)
    header_len: int          # Cumulative IP header length + L4 header length in bytes
    tcp_flags: int           # TCP flags bitmask, or 0 for UDP/ICMP
    tcp_window: int          # Advertised TCP window, or -1 for UDP/ICMP/non-TCP
    payload_len: int         # Transport payload length in bytes
    payload_entropy: float   # In-flight calculated Shannon entropy in [0.0, 8.0]
    is_fragment: bool        # True if packet has fragment offset > 0 or MF=1
    is_first_fragment: bool  # True if fragment offset == 0 and MF == 1
    l4_header_len: int = 0   # Transport header length (TCP=tcp_offset, UDP=8, ICMP=0 per CICIDS2017)


@dataclass
class PcapDiagnostics:
    """Telemetry and error accounting metrics for the ingestion session."""
    format: str = "unknown"
    link_type: int = 1
    link_type_name: str = "DLT_EN10MB (Ethernet)"
    total_packets_read: int = 0
    ipv4_packets_parsed: int = 0
    tcp_packets_parsed: int = 0
    udp_packets_parsed: int = 0
    icmp_packets_parsed: int = 0
    ipv6_packets_filtered: int = 0
    non_ip_packets_skipped: int = 0
    fragment_packets_skipped: int = 0  # Non-initial fragments (offset > 0)
    unsupported_l4_protocol: int = 0
    corrupted_packets_dropped: int = 0
    stream_truncated: bool = False
    warnings: List[str] = field(default_factory=list)
    first_timestamp: Optional[float] = None
    last_timestamp: Optional[float] = None

    @property
    def capture_duration_seconds(self) -> float:
        if self.first_timestamp is not None and self.last_timestamp is not None:
            return max(0.0, self.last_timestamp - self.first_timestamp)
        return 0.0

    def to_dict(self) -> Dict[str, Union[int, float, str, bool, List[str], None]]:
        d = asdict(self)
        d["capture_duration_seconds"] = self.capture_duration_seconds
        return d


# =============================================================================
# In-Flight Shannon Entropy Calculator
# =============================================================================

def calculate_shannon_entropy(data: Union[bytes, bytearray, memoryview]) -> float:
    """
    Computes Shannon entropy H(X) in bits per byte [0.0, 8.0].
    H(X) = -sum(P(x) * log2(P(x)))
    Evaluates in-flight without copying or persisting payload buffers.
    """
    n = len(data)
    if n == 0:
        return 0.0

    counts = [0] * 256
    for b in data:
        counts[b] += 1

    entropy = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            entropy -= p * math.log2(p)

    return float(entropy)


def decapsulate_link_layer(
    raw_buf: Union[bytes, bytearray, memoryview],
    link_type: int,
    diagnostics: Optional[PcapDiagnostics] = None,
) -> Optional[Union[bytes, bytearray, memoryview]]:
    """
    Strips Layer 2 headers and returns IPv4 packet bytes.
    Handles Ethernet II, 802.1Q VLAN, Linux Cooked v1, BSD Loopback, and Raw IP.
    """
    buf_len = len(raw_buf)

    # Case 1: DLT_EN10MB (Ethernet, 14 bytes)
    if link_type == DLT_EN10MB:
        if buf_len < 14:
            if diagnostics is not None:
                diagnostics.corrupted_packets_dropped += 1
            return None

        ether_type = struct.unpack("!H", raw_buf[12:14])[0]
        ip_offset = 14

        # Handle single or stacked 802.1Q / 802.1ad QinQ VLAN tags
        vlan_depth = 0
        while ether_type in (ETH_TYPE_8021Q, ETH_TYPE_QINQ):
            if vlan_depth >= 4 or buf_len < ip_offset + 4:
                if diagnostics is not None:
                    diagnostics.corrupted_packets_dropped += 1
                return None
            ether_type = struct.unpack("!H", raw_buf[ip_offset + 2:ip_offset + 4])[0]
            ip_offset += 4
            vlan_depth += 1

        if ether_type == ETH_TYPE_IP:
            return raw_buf[ip_offset:]
        elif ether_type == ETH_TYPE_IP6:
            if diagnostics is not None:
                diagnostics.ipv6_packets_filtered += 1
            return None
        else:
            if diagnostics is not None:
                diagnostics.non_ip_packets_skipped += 1
            return None

    # Case 2: DLT_LINUX_SLL (Linux Cooked Capture v1, 16 bytes)
    elif link_type == DLT_LINUX_SLL:
        if buf_len < 16:
            if diagnostics is not None:
                diagnostics.corrupted_packets_dropped += 1
            return None

        proto = struct.unpack("!H", raw_buf[14:16])[0]
        if proto == ETH_TYPE_IP:
            return raw_buf[16:]
        elif proto == ETH_TYPE_IP6:
            if diagnostics is not None:
                diagnostics.ipv6_packets_filtered += 1
            return None
        else:
            if diagnostics is not None:
                diagnostics.non_ip_packets_skipped += 1
            return None

    # Case 3: DLT_NULL (0) / DLT_LOOP (108) (BSD Loopback, 4 bytes)
    elif link_type in (DLT_NULL, DLT_LOOP):
        if buf_len < 4:
            if diagnostics is not None:
                diagnostics.corrupted_packets_dropped += 1
            return None

        # Protocol family can be native or big-endian. 2 = AF_INET
        family = struct.unpack("<I", raw_buf[:4])[0]
        if family != 2:
            family = struct.unpack(">I", raw_buf[:4])[0]

        if family == 2:  # AF_INET (IPv4)
            return raw_buf[4:]
        elif family in (24, 28, 30):  # AF_INET6
            if diagnostics is not None:
                diagnostics.ipv6_packets_filtered += 1
            return None
        else:
            if diagnostics is not None:
                diagnostics.non_ip_packets_skipped += 1
            return None

    # Case 4: DLT_RAW / DLT_RAW_ALT (Direct IP, 0 link bytes)
    elif link_type in (DLT_RAW, DLT_RAW_ALT):
        if buf_len < 20:
            if diagnostics is not None:
                diagnostics.corrupted_packets_dropped += 1
            return None

        version = raw_buf[0] >> 4
        if version == 4:
            return raw_buf
        elif version == 6:
            if diagnostics is not None:
                diagnostics.ipv6_packets_filtered += 1
            return None
        else:
            if diagnostics is not None:
                diagnostics.non_ip_packets_skipped += 1
            return None

    if diagnostics is not None:
        diagnostics.non_ip_packets_skipped += 1
    return None


def parse_ipv4_packet(
    ts: float,
    ip_buf: Union[bytes, bytearray, memoryview],
    diagnostics: Optional[PcapDiagnostics] = None,
) -> Optional[ParsedPacket]:
    """
    Parses an IPv4 frame and its transport layer (TCP/UDP/ICMP).
    Evaluates in-flight Shannon entropy on payload slice and releases raw bytes.
    """
    buf_len = len(ip_buf)
    if buf_len < 20:
        if diagnostics is not None:
            diagnostics.corrupted_packets_dropped += 1
        return None

    # Version & IHL
    ver_ihl = ip_buf[0]
    version = ver_ihl >> 4
    if version == 6:
        if diagnostics is not None:
            diagnostics.ipv6_packets_filtered += 1
        return None
    if version != 4:
        if diagnostics is not None:
            diagnostics.non_ip_packets_skipped += 1
        return None

    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or buf_len < ihl:
        if diagnostics is not None:
            diagnostics.corrupted_packets_dropped += 1
        return None

    # Total Length
    total_len = struct.unpack("!H", ip_buf[2:4])[0]
    if total_len < ihl:
        if diagnostics is not None:
            diagnostics.corrupted_packets_dropped += 1
        return None
    # Bounded by actual captured bytes in case of snaplen truncation
    actual_ip_len = min(buf_len, total_len)

    # Fragmentation check
    frag_field = struct.unpack("!H", ip_buf[6:8])[0]
    more_fragments = bool(frag_field & 0x2000)
    frag_offset = (frag_field & 0x1FFF) * 8

    is_fragment = (frag_offset > 0) or more_fragments
    is_first_fragment = (frag_offset == 0) and more_fragments

    # Non-initial fragments lack transport layer headers
    if frag_offset > 0:
        if diagnostics is not None:
            diagnostics.fragment_packets_skipped += 1
        return None

    # Extract IPs
    src_ip = socket.inet_ntoa(ip_buf[12:16])
    dst_ip = socket.inet_ntoa(ip_buf[16:20])
    protocol = ip_buf[9]

    l4_buf = ip_buf[ihl:actual_ip_len]
    l4_len = len(l4_buf)

    # ---------------------------------------------------------------------
    # TCP Parsing
    # ---------------------------------------------------------------------
    if protocol == IP_PROTO_TCP:
        if l4_len < 20:
            if diagnostics is not None:
                diagnostics.corrupted_packets_dropped += 1
            return None

        src_port, dst_port = struct.unpack("!HH", l4_buf[0:4])
        tcp_offset = ((l4_buf[12] >> 4) & 0x0F) * 4

        if tcp_offset < 20 or l4_len < tcp_offset:
            if diagnostics is not None:
                diagnostics.corrupted_packets_dropped += 1
            return None

        tcp_flags = l4_buf[13]
        tcp_window = struct.unpack("!H", l4_buf[14:16])[0]

        # In-flight Shannon entropy calculation on transport payload slice
        payload_slice = l4_buf[tcp_offset:]
        payload_len = len(payload_slice)
        entropy = calculate_shannon_entropy(payload_slice)

        header_len = ihl + tcp_offset
        if diagnostics is not None:
            diagnostics.ipv4_packets_parsed += 1
            diagnostics.tcp_packets_parsed += 1

        return ParsedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            ip_len=actual_ip_len,
            header_len=header_len,
            tcp_flags=tcp_flags,
            tcp_window=tcp_window,
            payload_len=payload_len,
            payload_entropy=entropy,
            is_fragment=is_fragment,
            is_first_fragment=is_first_fragment,
            l4_header_len=tcp_offset,
        )

    # ---------------------------------------------------------------------
    # UDP Parsing
    # ---------------------------------------------------------------------
    elif protocol == IP_PROTO_UDP:
        if l4_len < 8:
            if diagnostics is not None:
                diagnostics.corrupted_packets_dropped += 1
            return None

        src_port, dst_port = struct.unpack("!HH", l4_buf[0:4])

        # In-flight Shannon entropy calculation on UDP payload slice
        payload_slice = l4_buf[8:]
        payload_len = len(payload_slice)
        entropy = calculate_shannon_entropy(payload_slice)

        header_len = ihl + 8
        if diagnostics is not None:
            diagnostics.ipv4_packets_parsed += 1
            diagnostics.udp_packets_parsed += 1

        return ParsedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            ip_len=actual_ip_len,
            header_len=header_len,
            tcp_flags=0,
            tcp_window=-1,
            payload_len=payload_len,
            payload_entropy=entropy,
            is_fragment=is_fragment,
            is_first_fragment=is_first_fragment,
            l4_header_len=8,
        )

    # ---------------------------------------------------------------------
    # ICMP Parsing
    # ---------------------------------------------------------------------
    elif protocol == IP_PROTO_ICMP:
        if l4_len < 8:
            if diagnostics is not None:
                diagnostics.corrupted_packets_dropped += 1
            return None

        # Mapped to port 0 for CICFlowMeter compatibility
        src_port = 0
        dst_port = 0

        payload_slice = l4_buf[8:]
        payload_len = len(payload_slice)
        entropy = calculate_shannon_entropy(payload_slice)

        header_len = ihl + 8
        if diagnostics is not None:
            diagnostics.ipv4_packets_parsed += 1
            diagnostics.icmp_packets_parsed += 1

        return ParsedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            ip_len=actual_ip_len,
            header_len=header_len,
            tcp_flags=0,
            tcp_window=-1,
            payload_len=payload_len,
            payload_entropy=entropy,
            is_fragment=is_fragment,
            is_first_fragment=is_first_fragment,
            l4_header_len=0,
        )

    # ---------------------------------------------------------------------
    # Other L4 Protocols (e.g. GRE, ESP)
    # ---------------------------------------------------------------------
    else:
        if diagnostics is not None:
            diagnostics.unsupported_l4_protocol += 1
        return None


def decode_raw_packet(
    ts: float,
    raw_buf: Union[bytes, bytearray, memoryview],
    link_type: int,
    diagnostics: Optional[PcapDiagnostics] = None,
) -> Optional[ParsedPacket]:
    """
    Shared streaming packet decoder used by both offline PCAP/PCAPNG readers and live capture.
    Decapsulates Layer 2, decodes IPv4 TCP/UDP/ICMP, computes in-flight Shannon entropy,
    updates optional PcapDiagnostics counters, and releases raw payload slices immediately.
    """
    float_ts = float(ts)
    if not math.isfinite(float_ts):
        if diagnostics is not None:
            diagnostics.total_packets_read += 1
            diagnostics.corrupted_packets_dropped += 1
        return None

    if diagnostics is not None:
        diagnostics.total_packets_read += 1
        if diagnostics.first_timestamp is None:
            diagnostics.first_timestamp = float_ts
        diagnostics.last_timestamp = float_ts

    if not raw_buf:
        if diagnostics is not None:
            diagnostics.corrupted_packets_dropped += 1
        return None

    try:
        ip_buf = decapsulate_link_layer(raw_buf, link_type, diagnostics)
        if ip_buf is None:
            return None
        return parse_ipv4_packet(float_ts, ip_buf, diagnostics)
    except Exception:
        if diagnostics is not None:
            diagnostics.corrupted_packets_dropped += 1
        return None


# =============================================================================
# Streaming PCAP / PCAPNG Reader
# =============================================================================

class PcapStreamReader:
    """
    Memory-bounded streaming reader for PCAP and PCAPNG capture files.
    Decodes packets iteratively, extracts L2-L4 metadata and in-flight Shannon entropy,
    and yields ParsedPacket instances without retaining or exposing raw payloads.
    """

    def __init__(self, file_path_or_obj: Union[str, Path, BinaryIO]):
        self._owns_file = False
        self._file_obj: BinaryIO

        if isinstance(file_path_or_obj, (str, Path)):
            p = Path(file_path_or_obj)
            if not p.exists():
                raise FileNotFoundError(f"Capture file not found: {p}")
            self._file_obj = open(p, "rb")
            self._owns_file = True
        else:
            self._file_obj = file_path_or_obj

        self.diagnostics = PcapDiagnostics()
        self._reader: Union[dpkt.pcap.Reader, dpkt.pcapng.Reader]
        self._init_reader()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def close(self):
        """Releases underlying file handles if owned."""
        if self._owns_file and self._file_obj and not self._file_obj.closed:
            self._file_obj.close()

    def _init_reader(self):
        """
        Detects capture file format from magic bytes, validates link-layer types,
        and initializes dpkt streaming reader.
        """
        # Ensure we are at the beginning
        self._file_obj.seek(0)
        magic = self._file_obj.read(4)
        if len(magic) < 4:
            raise InvalidPcapHeaderError("Capture file is empty or too short (< 4 bytes).")

        self._file_obj.seek(0)

        # 1. Format Detection
        if magic in (MAGIC_PCAP_BE, MAGIC_PCAP_LE, MAGIC_PCAP_NANO_BE, MAGIC_PCAP_NANO_LE):
            self.diagnostics.format = "pcap"
            try:
                self._reader = dpkt.pcap.Reader(self._file_obj)
            except Exception as e:
                raise InvalidPcapHeaderError(f"Malformed PCAP header: {e}") from e

            link_type = self._reader.datalink()
            self._validate_and_set_link_type(link_type)

        elif magic == MAGIC_PCAPNG:
            self.diagnostics.format = "pcapng"
            # Inspect PCAPNG interface description blocks for link-type validation
            link_type = self._validate_pcapng_interfaces()
            self._file_obj.seek(0)
            try:
                self._reader = dpkt.pcapng.Reader(self._file_obj)
            except Exception as e:
                raise InvalidPcapHeaderError(f"Malformed PCAPNG header: {e}") from e

            self._validate_and_set_link_type(link_type)

        else:
            raise InvalidPcapHeaderError(
                f"Unsupported file format: invalid magic bytes 0x{magic.hex().upper()}."
            )

    def _validate_and_set_link_type(self, link_type: int):
        """Validates link type against support matrix and rejects SLL2 or unknown types."""
        self.diagnostics.link_type = link_type

        if link_type == DLT_LINUX_SLL2:
            raise UnsupportedLinkTypeError(
                "Linux Cooked Capture v2 (SLL2, LinkType 276) is not supported in Phase 1. "
                "Please capture on a specific interface or in standard Ethernet format."
            )

        if link_type not in SUPPORTED_LINK_TYPES:
            raise UnsupportedLinkTypeError(
                f"Unsupported data link type {link_type}. Supported types: "
                f"Ethernet (1), Linux Cooked v1 (113), BSD Loopback (0/108), Raw IP (12/101)."
            )

        self.diagnostics.link_type_name = SUPPORTED_LINK_TYPES[link_type]

    def _validate_pcapng_interfaces(self) -> int:
        """
        Inspects PCAPNG blocks to collect all Interface Description Blocks (IDBs).
        Rejects files containing multiple interfaces with conflicting link types (Remedy H-1).
        Returns the confirmed uniform link type.
        """
        pos = self._file_obj.tell()
        self._file_obj.seek(0)

        # Determine total stream length to bound block traversal safely
        self._file_obj.seek(0, 2)
        stream_size = self._file_obj.tell()
        self._file_obj.seek(0)

        # Read SHB header (first 12 bytes contain Type, Length, BOM)
        shb_hdr = self._file_obj.read(12)
        if len(shb_hdr) < 12:
            raise InvalidPcapHeaderError("PCAPNG Section Header Block truncated.")

        blk_type_bytes = shb_hdr[:4]
        if blk_type_bytes != MAGIC_PCAPNG:
            raise InvalidPcapHeaderError("First block in PCAPNG is not an SHB.")

        # Determine endianness from the 4-byte Byte-Order Magic (BOM) at offset 8..12
        bom_bytes = shb_hdr[8:12]
        if bom_bytes == b"\x4d\x3c\x2b\x1a":
            endian_char = "<"  # Little-endian
        elif bom_bytes == b"\x1a\x2b\x3c\x4d":
            endian_char = ">"  # Big-endian
        else:
            raise InvalidPcapHeaderError(f"Unknown PCAPNG Byte-Order Magic: 0x{bom_bytes.hex()}.")

        # Unpack block length with determined endianness
        blk_len = struct.unpack(f"{endian_char}I", shb_hdr[4:8])[0]
        if blk_len < 28 or blk_len > stream_size:
            raise InvalidPcapHeaderError("Invalid or truncated block length in PCAPNG SHB.")

        self._file_obj.seek(blk_len)

        idb_link_types: List[int] = []

        # Scan blocks for IDBs before packet records
        while self._file_obj.tell() + 8 <= stream_size:
            block_start = self._file_obj.tell()
            hdr = self._file_obj.read(8)
            if len(hdr) < 8:
                break
            b_type, b_len = struct.unpack(f"{endian_char}II", hdr)
            if b_len < 12 or block_start + b_len > stream_size:
                raise InvalidPcapHeaderError("Corrupted or truncated block length in PCAPNG header.")

            # Block type 1 is Interface Description Block (IDB)
            if b_type == 1:
                if b_len < 20:
                    raise InvalidPcapHeaderError("Truncated PCAPNG Interface Description Block.")
                idb_head = self._file_obj.read(2)
                if len(idb_head) == 2:
                    l_type = struct.unpack(f"{endian_char}H", idb_head)[0]
                    idb_link_types.append(l_type)
                self._file_obj.seek(block_start + b_len)
            elif b_type in (2, 3, 6):  # Packet blocks (PB, SPB, or EPB)
                # First packet reached; interface definitions precede packets
                break
            else:
                self._file_obj.seek(block_start + b_len)

        self._file_obj.seek(pos)

        if not idb_link_types:
            raise InvalidPcapHeaderError("Malformed PCAPNG header: IDB not found.")

        unique_types = set(idb_link_types)
        if len(unique_types) > 1:
            raise UnsupportedLinkTypeError(
                f"PCAPNG file contains multiple interfaces with conflicting link types: {sorted(list(unique_types))}. "
                f"Phase 1 requires homogeneous interface link types."
            )

        return idb_link_types[0]

    def read_packets(self) -> Generator[ParsedPacket, None, None]:
        """
        Streams packets sequentially from the capture.
        Decapsulates link layer, decodes IPv4 TCP/UDP/ICMP, computes in-flight
        Shannon entropy, and yields ParsedPacket instances.
        Handles container truncation and corrupted frames gracefully without crashing.
        """
        reader_iter = iter(self._reader)
        while True:
            try:
                ts, raw_buf = next(reader_iter)
            except StopIteration:
                break
            except (dpkt.NeedData, dpkt.UnpackError, struct.error, ValueError, EOFError, MemoryError) as exc:
                self.diagnostics.stream_truncated = True
                self.diagnostics.corrupted_packets_dropped += 1
                self.diagnostics.warnings.append(f"Capture stream truncated or corrupted mid-record: {exc}")
                break

            packet = decode_raw_packet(
                ts=ts,
                raw_buf=raw_buf,
                link_type=self.diagnostics.link_type,
                diagnostics=self.diagnostics,
            )
            if packet is not None:
                yield packet

    def _decapsulate_link_layer(self, raw_buf: bytes, link_type: int) -> Optional[bytes]:
        """Delegates to the shared L2 decapsulator with this reader's diagnostics."""
        result = decapsulate_link_layer(raw_buf, link_type, self.diagnostics)
        return bytes(result) if isinstance(result, memoryview) else result

    def _parse_ipv4(self, ts: float, ip_buf: bytes) -> Optional[ParsedPacket]:
        """Delegates to the shared IPv4/L4 decoder with this reader's diagnostics."""
        return parse_ipv4_packet(ts, ip_buf, self.diagnostics)
