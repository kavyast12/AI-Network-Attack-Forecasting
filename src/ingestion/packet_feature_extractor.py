"""
Packet-Level Streaming Feature Extractor (Task 3E).

Independent, lightweight, O(1)-memory online extractor operating on ParsedPacket
records produced by PcapStreamReader (and future live capture adapters).

Design Principles:
- Incremental packet-by-packet processing via bounded Welford OnlineStats accumulators
- Zero raw packet buffering and zero application payload retention
- Independent of Flask, SQLite database, and ML model artifacts
- Strict input validation (rejects non-finite timestamps/entropy and negative lengths)
- Safe handling of empty observation windows, zero-duration windows, and out-of-order packets

Direction Determination Policy:
- ParsedPacket records carry src_ip and dst_ip without link-layer ingress/egress flags.
- When `local_ips` and/or `local_subnets` are configured:
  * src is local and dst is non-local -> outgoing
  * dst is local and src is non-local -> incoming
  * both local (internal/loopback) or both non-local (transit) -> unknown direction
- When neither `local_ips` nor `local_subnets` is configured:
  * all packets are accounted under unknown direction (direction_configured = False)
"""

import ipaddress
import math
from typing import Any, Dict, FrozenSet, Iterable, Optional, Tuple, Union

from src.ingestion.flow_assembler import (
    OnlineStats,
    TCP_ACK,
    TCP_CWR,
    TCP_ECE,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
)
from src.ingestion.pcap_parser import (
    IP_PROTO_ICMP,
    IP_PROTO_TCP,
    IP_PROTO_UDP,
    ParsedPacket,
)


IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def _safe_float(value: float, default: float = 0.0) -> float:
    """Guarantees finite float output."""
    val = float(value)
    return val if math.isfinite(val) else default


class PacketFeatureExtractor:
    """
    Bounded-memory online packet-level statistical feature extractor.
    Computes counts, packet/payload length distributions, directional metrics,
    L4 protocol & TCP flag counters, IAT stats, rates, and payload entropy stats
    over an observation window without storing packets or payloads.
    """

    def __init__(
        self,
        local_ips: Optional[Iterable[str]] = None,
        local_subnets: Optional[Iterable[str]] = None,
    ):
        self._local_ips: FrozenSet[str] = frozenset(
            str(ipaddress.ip_address(str(ip).strip()))
            for ip in (local_ips or ())
            if str(ip).strip()
        )
        self._local_subnets: Tuple[IPNetwork, ...] = tuple(
            ipaddress.ip_network(str(cidr).strip(), strict=False)
            for cidr in (local_subnets or ())
            if str(cidr).strip()
        )
        self._direction_configured: bool = bool(self._local_ips or self._local_subnets)

        # Internal fixed O(1) state accumulators (initialized in reset)
        self._packet_count: int = 0
        self._total_bytes: int = 0
        self._payload_bytes_total: int = 0

        self._first_ts: Optional[float] = None
        self._last_ts: Optional[float] = None
        self._high_water_ts: Optional[float] = None
        self._out_of_order_packets: int = 0

        self._incoming_packet_count: int = 0
        self._outgoing_packet_count: int = 0
        self._unknown_direction_packet_count: int = 0
        self._incoming_bytes: int = 0
        self._outgoing_bytes: int = 0
        self._unknown_direction_bytes: int = 0

        self._tcp_packet_count: int = 0
        self._udp_packet_count: int = 0
        self._icmp_packet_count: int = 0
        self._other_protocol_packet_count: int = 0

        self._tcp_syn_count: int = 0
        self._tcp_ack_count: int = 0
        self._tcp_fin_count: int = 0
        self._tcp_rst_count: int = 0
        self._tcp_psh_count: int = 0
        self._tcp_urg_count: int = 0
        self._tcp_cwe_count: int = 0
        self._tcp_ece_count: int = 0

        self._pkt_len_stats: OnlineStats = OnlineStats()
        self._payload_len_stats: OnlineStats = OnlineStats()
        self._iat_stats: OnlineStats = OnlineStats()
        self._entropy_stats: OnlineStats = OnlineStats()

    def reset(self) -> None:
        """Resets all packet counters and online statistics for a new observation window."""
        self._packet_count = 0
        self._total_bytes = 0
        self._payload_bytes_total = 0

        self._first_ts = None
        self._last_ts = None
        self._high_water_ts = None
        self._out_of_order_packets = 0

        self._incoming_packet_count = 0
        self._outgoing_packet_count = 0
        self._unknown_direction_packet_count = 0
        self._incoming_bytes = 0
        self._outgoing_bytes = 0
        self._unknown_direction_bytes = 0

        self._tcp_packet_count = 0
        self._udp_packet_count = 0
        self._icmp_packet_count = 0
        self._other_protocol_packet_count = 0

        self._tcp_syn_count = 0
        self._tcp_ack_count = 0
        self._tcp_fin_count = 0
        self._tcp_rst_count = 0
        self._tcp_psh_count = 0
        self._tcp_urg_count = 0
        self._tcp_cwe_count = 0
        self._tcp_ece_count = 0

        self._pkt_len_stats = OnlineStats()
        self._payload_len_stats = OnlineStats()
        self._iat_stats = OnlineStats()
        self._entropy_stats = OnlineStats()

    @staticmethod
    def _validate_packet(pkt: ParsedPacket) -> None:
        """Validates ParsedPacket measurements upfront before mutating extractor state."""
        if not isinstance(pkt, ParsedPacket):
            raise TypeError(f"Expected ParsedPacket instance, got {type(pkt).__name__}.")

        if (
            not isinstance(pkt.timestamp, (int, float))
            or isinstance(pkt.timestamp, bool)
            or not math.isfinite(pkt.timestamp)
        ):
            raise ValueError(f"Invalid packet timestamp: {pkt.timestamp!r}. Must be finite.")

        if isinstance(pkt.ip_len, bool) or not isinstance(pkt.ip_len, int) or pkt.ip_len < 0:
            raise ValueError(f"Invalid packet ip_len: {pkt.ip_len!r}. Must be non-negative int.")

        if isinstance(pkt.header_len, bool) or not isinstance(pkt.header_len, int) or pkt.header_len < 0:
            raise ValueError(f"Invalid packet header_len: {pkt.header_len!r}. Must be non-negative int.")

        if isinstance(pkt.payload_len, bool) or not isinstance(pkt.payload_len, int) or pkt.payload_len < 0:
            raise ValueError(f"Invalid packet payload_len: {pkt.payload_len!r}. Must be non-negative int.")

        if (
            not isinstance(pkt.payload_entropy, (int, float))
            or isinstance(pkt.payload_entropy, bool)
            or not math.isfinite(pkt.payload_entropy)
            or pkt.payload_entropy < 0.0
            or pkt.payload_entropy > 8.0 + 1e-6
        ):
            raise ValueError(
                f"Invalid packet payload_entropy: {pkt.payload_entropy!r}. Must be finite in [0.0, 8.0]."
            )

    def _is_local_ip(self, ip_str: str) -> bool:
        """Checks whether an IP string matches configured local_ips or local_subnets."""
        if ip_str in self._local_ips:
            return True
        if not self._local_subnets:
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in self._local_subnets)

    def _classify_direction(self, src_ip: str, dst_ip: str) -> str:
        """
        Determines packet direction relative to configured local endpoints:
        - 'outgoing': local src -> non-local dst
        - 'incoming': non-local src -> local dst
        - 'unknown': no local context configured, both local, or both non-local
        """
        if not self._direction_configured:
            return "unknown"

        src_local = self._is_local_ip(src_ip)
        dst_local = self._is_local_ip(dst_ip)

        if src_local and not dst_local:
            return "outgoing"
        if dst_local and not src_local:
            return "incoming"
        return "unknown"

    def process_packet(self, pkt: ParsedPacket) -> None:
        """
        Incrementally updates bounded-memory online statistics from a single ParsedPacket.
        Validates inputs upfront so invalid packets never partially mutate state.
        """
        self._validate_packet(pkt)

        # 1. Timestamps & Monotonic IAT Tracking (out-of-order negative deltas excluded)
        ts = float(pkt.timestamp)
        if self._first_ts is None or ts < self._first_ts:
            self._first_ts = ts
        if self._last_ts is None or ts > self._last_ts:
            self._last_ts = ts

        if self._high_water_ts is None:
            self._high_water_ts = ts
        elif ts < self._high_water_ts:
            self._out_of_order_packets += 1
        else:
            iat_us = (ts - self._high_water_ts) * 1_000_000.0
            self._iat_stats.update(iat_us)
            self._high_water_ts = ts

        # 2. Volume, Packet Length & Payload Length / Entropy
        pkt_len = int(pkt.ip_len)
        payload_len = int(pkt.payload_len)

        self._packet_count += 1
        self._total_bytes += pkt_len
        self._payload_bytes_total += payload_len

        self._pkt_len_stats.update(pkt_len)
        self._payload_len_stats.update(payload_len)
        if payload_len > 0:
            self._entropy_stats.update(float(pkt.payload_entropy))

        # 3. Directional Accounting
        direction = self._classify_direction(pkt.src_ip, pkt.dst_ip)
        if direction == "incoming":
            self._incoming_packet_count += 1
            self._incoming_bytes += pkt_len
        elif direction == "outgoing":
            self._outgoing_packet_count += 1
            self._outgoing_bytes += pkt_len
        else:
            self._unknown_direction_packet_count += 1
            self._unknown_direction_bytes += pkt_len

        # 4. Protocol & TCP Flag Counters
        if pkt.protocol == IP_PROTO_TCP:
            self._tcp_packet_count += 1
            flags = int(pkt.tcp_flags)
            if flags & TCP_SYN:
                self._tcp_syn_count += 1
            if flags & TCP_ACK:
                self._tcp_ack_count += 1
            if flags & TCP_FIN:
                self._tcp_fin_count += 1
            if flags & TCP_RST:
                self._tcp_rst_count += 1
            if flags & TCP_PSH:
                self._tcp_psh_count += 1
            if flags & TCP_URG:
                self._tcp_urg_count += 1
            if flags & TCP_CWR:
                self._tcp_cwe_count += 1
            if flags & TCP_ECE:
                self._tcp_ece_count += 1
        elif pkt.protocol == IP_PROTO_UDP:
            self._udp_packet_count += 1
        elif pkt.protocol == IP_PROTO_ICMP:
            self._icmp_packet_count += 1
        else:
            self._other_protocol_packet_count += 1

    def process_stream(self, packets: Iterable[ParsedPacket]) -> Dict[str, Any]:
        """Processes an iterable of ParsedPacket objects and returns the final window snapshot."""
        for pkt in packets:
            self.process_packet(pkt)
        return self.snapshot()

    def snapshot(self) -> Dict[str, Any]:
        """
        Returns a complete, finite, JSON-ready dictionary of packet-level statistics
        for the current observation window without mutating extractor state.
        """
        if self._first_ts is not None and self._last_ts is not None:
            duration_sec = max(0.0, self._last_ts - self._first_ts)
        else:
            duration_sec = 0.0
        duration_us = duration_sec * 1_000_000.0

        if duration_sec > 0.0:
            packet_rate = self._packet_count / duration_sec
            byte_rate = self._total_bytes / duration_sec
        else:
            packet_rate = 0.0
            byte_rate = 0.0

        has_pkts = self._packet_count > 0
        has_iat = self._iat_stats.count > 0
        has_entropy = self._entropy_stats.count > 0

        return {
            # Window & volume
            "packet_count": self._packet_count,
            "total_bytes": self._total_bytes,
            "first_timestamp": _safe_float(self._first_ts) if self._first_ts is not None else None,
            "last_timestamp": _safe_float(self._last_ts) if self._last_ts is not None else None,
            "window_duration_sec": _safe_float(duration_sec),
            "window_duration_us": _safe_float(duration_us),
            # Packet length stats (ip_len, bytes)
            "packet_len_min": _safe_float(self._pkt_len_stats.min_val) if has_pkts else 0.0,
            "packet_len_max": _safe_float(self._pkt_len_stats.max_val) if has_pkts else 0.0,
            "packet_len_mean": _safe_float(self._pkt_len_stats.mean) if has_pkts else 0.0,
            "packet_len_std": _safe_float(self._pkt_len_stats.std),
            "packet_len_variance": _safe_float(self._pkt_len_stats.variance),
            # Directional stats
            "direction_configured": self._direction_configured,
            "incoming_packet_count": self._incoming_packet_count,
            "outgoing_packet_count": self._outgoing_packet_count,
            "unknown_direction_packet_count": self._unknown_direction_packet_count,
            "incoming_bytes": self._incoming_bytes,
            "outgoing_bytes": self._outgoing_bytes,
            "unknown_direction_bytes": self._unknown_direction_bytes,
            # Protocol counts
            "tcp_packet_count": self._tcp_packet_count,
            "udp_packet_count": self._udp_packet_count,
            "icmp_packet_count": self._icmp_packet_count,
            "other_protocol_packet_count": self._other_protocol_packet_count,
            # TCP flag counts
            "tcp_syn_count": self._tcp_syn_count,
            "tcp_ack_count": self._tcp_ack_count,
            "tcp_fin_count": self._tcp_fin_count,
            "tcp_rst_count": self._tcp_rst_count,
            "tcp_psh_count": self._tcp_psh_count,
            "tcp_urg_count": self._tcp_urg_count,
            "tcp_cwe_count": self._tcp_cwe_count,
            "tcp_ece_count": self._tcp_ece_count,
            # IAT statistics (microseconds)
            "iat_min_us": _safe_float(self._iat_stats.min_val) if has_iat else 0.0,
            "iat_max_us": _safe_float(self._iat_stats.max_val) if has_iat else 0.0,
            "iat_mean_us": _safe_float(self._iat_stats.mean) if has_iat else 0.0,
            "iat_std_us": _safe_float(self._iat_stats.std),
            "out_of_order_packets": self._out_of_order_packets,
            # Throughput rates
            "packet_rate_per_sec": _safe_float(packet_rate),
            "byte_rate_per_sec": _safe_float(byte_rate),
            # Payload length statistics (bytes)
            "payload_bytes_total": self._payload_bytes_total,
            "payload_len_min": _safe_float(self._payload_len_stats.min_val) if has_pkts else 0.0,
            "payload_len_max": _safe_float(self._payload_len_stats.max_val) if has_pkts else 0.0,
            "payload_len_mean": _safe_float(self._payload_len_stats.mean) if has_pkts else 0.0,
            "payload_len_std": _safe_float(self._payload_len_stats.std),
            # Payload entropy statistics (over non-empty payload packets)
            "nonempty_payload_packet_count": self._entropy_stats.count,
            "payload_entropy_min": _safe_float(self._entropy_stats.min_val) if has_entropy else 0.0,
            "payload_entropy_max": _safe_float(self._entropy_stats.max_val) if has_entropy else 0.0,
            "payload_entropy_mean": _safe_float(self._entropy_stats.mean) if has_entropy else 0.0,
            "payload_entropy_std": _safe_float(self._entropy_stats.std),
        }
