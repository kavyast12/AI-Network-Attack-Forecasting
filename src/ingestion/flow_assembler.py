"""
Streaming Bi-Directional Flow Assembler (Phase 1, Task 3).

Converts a stream of ParsedPacket records into CICIDS2017-compatible 70-feature
flow representations without retaining raw application payloads.

Verified Design & Alignment (Task 3 / Task 3A):
- Canonical bidirectional 5-tuple identification (IP_A, Port_A, IP_B, Port_B, Proto)
- First observed packet establishes forward direction; reverse traffic updates backward stats
- ICMP uses zero ports for Phase 1
- Online O(1) variance/std statistics via Welford's algorithm
- Clean N-packet packet-length statistics over transport payload lengths (payload_len)
  (Note: CICIDS2017 CSV exports contained a legacy initial-packet double-counting quirk in
  Packet Length Mean / Average Packet Size; this implementation uses clean N-packet statistics)
- Transport-layer header accounting via l4_header_len (TCP=actual tcp_offset, UDP=8, ICMP=0)
  (Note: CICIDS2017 CSVs exhibited header-length anomalies on UDP; clean 8-byte UDP headers used here)
- Subflow features copy flow totals (matching >99.995% of observed CICIDS2017 training data)
- 5.0s Active/Idle segmentation threshold; 120.0s idle timeout; 600.0s active lifetime cap
- Bounded active flow table with zero-loss LRU eviction (emits partial flows rather than dropping)
- TCP four-way teardown tracking: pending-close wait for final ACK + bounded FIN-linger expiry
- Bounded close-tail ACK absorption: after bidirectional FIN closure (`tcp_fin`), absorbs delayed
  duplicate ACK-only tail packets (e.g., second final ACK in simultaneous close) within a fixed
  `close_tail_sec` window and capped tombstone table without swallowing new SYN connections
- No-reordering O(1)-memory out-of-order timestamp policy:
  * All packets (including out-of-order arrivals) update packet counts, bytes, lengths, headers,
    flags, and [first_ts, last_ts] duration bounds so Flow Duration reflects true min/max span.
  * Negative inter-arrival deltas (pkt.timestamp < flow.last_ts or last directional timestamp)
    are NOT clamped to fake 0.0 IAT intervals; instead, negative deltas are excluded from IAT
    accumulators while incrementing both per-flow and global out_of_order_packets counters.
  * Active/Idle segmentation advances monotonically using max(last_activity_ts, pkt.timestamp).
"""

from collections import OrderedDict
from dataclasses import dataclass, field, asdict
import math
from typing import Any, Dict, Generator, Iterable, List, Optional, Tuple

from src.ingestion.pcap_parser import ParsedPacket, IP_PROTO_TCP, IP_PROTO_UDP, IP_PROTO_ICMP


# =============================================================================
# Exact 70-Feature Manifest (Frozen Detection Model Input Contract)
# =============================================================================

EXPECTED_FEATURE_NAMES: Tuple[str, ...] = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Fwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
)

# TCP flag bitmasks (RFC 793 / RFC 3168)
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80


# =============================================================================
# Online Welford Statistics Accumulator
# =============================================================================

@dataclass(slots=True)
class OnlineStats:
    """
    O(1)-memory streaming summary statistics using Welford's algorithm.
    Computes exact count, sum, min, max, mean, sample variance, and sample std
    without storing per-packet value arrays.
    """
    count: int = 0
    total: float = 0.0
    mean: float = 0.0
    m2: float = 0.0
    min_val: float = 0.0
    max_val: float = 0.0

    def update(self, value: float) -> None:
        val = float(value)
        if not math.isfinite(val):
            return

        if self.count == 0:
            self.min_val = val
            self.max_val = val
        else:
            if val < self.min_val:
                self.min_val = val
            if val > self.max_val:
                self.max_val = val

        self.count += 1
        self.total += val
        delta = val - self.mean
        self.mean += delta / self.count
        delta2 = val - self.mean
        self.m2 += delta * delta2

    @property
    def variance(self) -> float:
        """Sample variance (N - 1 denominator), returning 0.0 when count <= 1."""
        if self.count <= 1:
            return 0.0
        return max(0.0, self.m2 / (self.count - 1))

    @property
    def std(self) -> float:
        """Sample standard deviation, returning 0.0 when count <= 1."""
        return math.sqrt(self.variance)


# =============================================================================
# Flow State, Output, and Diagnostics Structures
# =============================================================================

CanonicalKey = Tuple[str, int, str, int, int]


@dataclass(slots=True)
class FlowState:
    """
    Mutable internal state for a single active bidirectional network flow.
    PRIVACY GUARANTEE: Stores zero raw packet payload bytes.
    """
    flow_id: str
    canonical_key: CanonicalKey
    fwd_ip: str
    fwd_port: int
    bwd_ip: str
    bwd_port: int
    protocol: int
    session_sequence: int
    first_ts: float
    last_ts: float
    starts_mid_session: bool
    active_start_ts: float
    last_activity_ts: float

    last_fwd_ts: Optional[float] = None
    last_bwd_ts: Optional[float] = None

    fwd_len_stats: OnlineStats = field(default_factory=OnlineStats)
    bwd_len_stats: OnlineStats = field(default_factory=OnlineStats)
    all_len_stats: OnlineStats = field(default_factory=OnlineStats)

    flow_iat_stats: OnlineStats = field(default_factory=OnlineStats)
    fwd_iat_stats: OnlineStats = field(default_factory=OnlineStats)
    bwd_iat_stats: OnlineStats = field(default_factory=OnlineStats)

    active_stats: OnlineStats = field(default_factory=OnlineStats)
    idle_stats: OnlineStats = field(default_factory=OnlineStats)

    fwd_header_bytes: int = 0
    bwd_header_bytes: int = 0
    min_seg_size_fwd: Optional[int] = None

    fwd_psh_flags: int = 0
    fwd_urg_flags: int = 0
    fin_count: int = 0
    syn_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    ack_count: int = 0
    urg_count: int = 0
    cwe_count: int = 0
    ece_count: int = 0

    tcp_fin_fwd: bool = False
    tcp_fin_bwd: bool = False
    fin_close_pending: bool = False
    fin_pending_ts: Optional[float] = None
    tcp_rst_seen: bool = False

    init_win_fwd: int = -1
    init_win_bwd: int = -1
    act_data_pkt_fwd: int = 0
    out_of_order_packets: int = 0

    # Decoupled packet telemetry (never injected into the 70 detection features)
    entropy_stats: OnlineStats = field(default_factory=OnlineStats)
    has_first_fragment: bool = False


@dataclass(frozen=True, slots=True)
class AssembledFlow:
    """
    Completed flow record emitted by FlowAssembler.
    `features` conforms strictly to the 70-feature frozen detection contract.
    """
    features: Dict[str, float]
    metadata: Dict[str, Any]
    packet_telemetry: Dict[str, Any]


@dataclass
class AssemblerDiagnostics:
    """Accounting and operational telemetry for FlowAssembler execution."""
    total_packets_processed: int = 0
    total_flows_emitted: int = 0
    flows_closed_idle_timeout: int = 0
    flows_closed_active_timeout: int = 0
    flows_closed_tcp_fin: int = 0
    flows_closed_tcp_rst: int = 0
    flows_closed_eviction: int = 0
    flows_closed_eof: int = 0
    out_of_order_packets: int = 0
    close_tail_packets_absorbed: int = 0
    eviction_warning: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# =============================================================================
# Helper Functions
# =============================================================================

def build_canonical_key(pkt: ParsedPacket) -> CanonicalKey:
    """
    Computes a canonical bidirectional 5-tuple key independent of packet direction.
    For ICMP, ports are 0 on both endpoints (per Phase 1 specification).
    """
    if pkt.protocol == IP_PROTO_ICMP:
        ep1 = (pkt.src_ip, 0)
        ep2 = (pkt.dst_ip, 0)
    else:
        ep1 = (pkt.src_ip, pkt.src_port)
        ep2 = (pkt.dst_ip, pkt.dst_port)

    if ep1 <= ep2:
        return (ep1[0], ep1[1], ep2[0], ep2[1], pkt.protocol)
    return (ep2[0], ep2[1], ep1[0], ep1[1], pkt.protocol)


def _resolve_l4_header_len(pkt: ParsedPacket) -> int:
    """
    Resolves transport header length safely while remaining backward-compatible with
    14-argument ParsedPacket constructions that omit l4_header_len (default 0).
    """
    if pkt.protocol == IP_PROTO_ICMP:
        return 0
    if pkt.l4_header_len > 0:
        return int(pkt.l4_header_len)
    if pkt.protocol == IP_PROTO_UDP:
        return 8
    # Legacy fallback for TCP ParsedPacket constructed without explicit l4_header_len
    return max(0, int(pkt.header_len) - 20)


# =============================================================================
# Streaming Flow Assembler
# =============================================================================

class FlowAssembler:
    """
    Incremental bidirectional flow assembler transforming ParsedPacket streams
    into 70-feature vectors compatible with DetectionService / DetectionPredictor.
    """

    def __init__(
        self,
        idle_timeout_sec: float = 120.0,
        active_timeout_sec: float = 600.0,
        activity_timeout_sec: float = 5.0,
        fin_linger_sec: float = 5.0,
        close_tail_sec: Optional[float] = None,
        max_active_flows: int = 50_000,
        max_closed_tails: int = 10_000,
        sweep_interval_packets: int = 1_000,
    ):
        if idle_timeout_sec <= 0:
            raise ValueError("idle_timeout_sec must be positive.")
        if active_timeout_sec <= 0:
            raise ValueError("active_timeout_sec must be positive.")
        if activity_timeout_sec <= 0:
            raise ValueError("activity_timeout_sec must be positive.")
        if fin_linger_sec <= 0:
            raise ValueError("fin_linger_sec must be positive.")
        resolved_close_tail = fin_linger_sec if close_tail_sec is None else float(close_tail_sec)
        if resolved_close_tail < 0:
            raise ValueError("close_tail_sec must be non-negative.")
        if max_active_flows < 1:
            raise ValueError("max_active_flows must be at least 1.")
        if max_closed_tails < 1:
            raise ValueError("max_closed_tails must be at least 1.")

        self.idle_timeout_sec = float(idle_timeout_sec)
        self.active_timeout_sec = float(active_timeout_sec)
        self.activity_timeout_sec = float(activity_timeout_sec)
        self.fin_linger_sec = float(fin_linger_sec)
        self.close_tail_sec = float(resolved_close_tail)
        self.max_active_flows = int(max_active_flows)
        self.max_closed_tails = int(max_closed_tails)
        self.sweep_interval_packets = max(1, int(sweep_interval_packets))

        self._active_flows: "OrderedDict[CanonicalKey, FlowState]" = OrderedDict()
        # Separate small index of flows awaiting TCP 4-way teardown final ACK (key -> fin_pending_ts)
        self._fin_pending_keys: "OrderedDict[CanonicalKey, float]" = OrderedDict()
        # Bounded tombstone cache of recently tcp_fin-closed flows (key -> closed_ts) for close-tail ACKs
        self._closed_tcp_tails: "OrderedDict[CanonicalKey, float]" = OrderedDict()
        # Bounded LRU session sequence counter to avoid unbounded memory under floods
        self._session_counters: "OrderedDict[CanonicalKey, int]" = OrderedDict()
        self._max_session_history = max(100_000, self.max_active_flows * 2)
        self._stream_high_water_ts: Optional[float] = None
        self._last_sweep_ts: Optional[float] = None
        self.diagnostics = AssemblerDiagnostics()

    def _next_session_sequence(self, key: CanonicalKey) -> int:
        seq = self._session_counters.get(key, 0) + 1
        self._session_counters[key] = seq
        self._session_counters.move_to_end(key)
        while len(self._session_counters) > self._max_session_history:
            self._session_counters.popitem(last=False)
        return seq

    def _create_flow_state(self, key: CanonicalKey, pkt: ParsedPacket) -> FlowState:
        seq = self._next_session_sequence(key)
        is_icmp = pkt.protocol == IP_PROTO_ICMP
        fwd_port = 0 if is_icmp else pkt.src_port
        bwd_port = 0 if is_icmp else pkt.dst_port
        flow_id = f"{pkt.src_ip}:{fwd_port}-{pkt.dst_ip}:{bwd_port}-{pkt.protocol}#{seq}"
        if pkt.protocol == IP_PROTO_TCP:
            # A clean TCP session origin must have SYN set and ACK clear (SYN+ACK or ACK starts mid-session)
            starts_mid = ((pkt.tcp_flags & TCP_SYN) == 0) or ((pkt.tcp_flags & TCP_ACK) != 0)
        else:
            starts_mid = False

        flow = FlowState(
            flow_id=flow_id,
            canonical_key=key,
            fwd_ip=pkt.src_ip,
            fwd_port=fwd_port,
            bwd_ip=pkt.dst_ip,
            bwd_port=bwd_port,
            protocol=pkt.protocol,
            session_sequence=seq,
            first_ts=pkt.timestamp,
            last_ts=pkt.timestamp,
            starts_mid_session=starts_mid,
            active_start_ts=pkt.timestamp,
            last_activity_ts=pkt.timestamp,
        )
        self._update_flow_with_packet(flow, pkt, is_first_packet=True)
        return flow

    def _update_flow_with_packet(
        self, flow: FlowState, pkt: ParsedPacket, is_first_packet: bool = False
    ) -> None:
        is_icmp = pkt.protocol == IP_PROTO_ICMP
        pkt_src_port = 0 if is_icmp else pkt.src_port
        is_fwd = (pkt.src_ip == flow.fwd_ip) and (pkt_src_port == flow.fwd_port)

        # 1. Timestamps, Out-of-Order Policy, IATs, and Active/Idle Segmentation
        if not is_first_packet:
            if pkt.timestamp < flow.last_ts:
                self.diagnostics.out_of_order_packets += 1
                flow.out_of_order_packets += 1
            else:
                flow_iat_us = (pkt.timestamp - flow.last_ts) * 1_000_000.0
                flow.flow_iat_stats.update(flow_iat_us)

            if pkt.timestamp < flow.first_ts:
                flow.first_ts = pkt.timestamp
            if pkt.timestamp > flow.last_ts:
                flow.last_ts = pkt.timestamp

            # Active/Idle segmentation (5.0s threshold) advances monotonically
            if pkt.timestamp > flow.last_activity_ts:
                gap_sec = pkt.timestamp - flow.last_activity_ts
                if gap_sec > self.activity_timeout_sec:
                    active_dur_us = (flow.last_activity_ts - flow.active_start_ts) * 1_000_000.0
                    if active_dur_us > 0.0:
                        flow.active_stats.update(active_dur_us)
                    flow.idle_stats.update(gap_sec * 1_000_000.0)
                    flow.active_start_ts = pkt.timestamp
                flow.last_activity_ts = pkt.timestamp

        # 2. Directional Packet Lengths, IATs, Headers & Windows
        payload_len = max(0, int(pkt.payload_len))
        flow.all_len_stats.update(payload_len)
        l4_hdr_len = _resolve_l4_header_len(pkt)

        if is_fwd:
            if flow.last_fwd_ts is not None:
                if pkt.timestamp >= flow.last_fwd_ts:
                    fwd_iat_us = (pkt.timestamp - flow.last_fwd_ts) * 1_000_000.0
                    flow.fwd_iat_stats.update(fwd_iat_us)
                    flow.last_fwd_ts = pkt.timestamp
            else:
                flow.last_fwd_ts = pkt.timestamp

            flow.fwd_len_stats.update(payload_len)
            flow.fwd_header_bytes += l4_hdr_len

            if flow.min_seg_size_fwd is None or l4_hdr_len < flow.min_seg_size_fwd:
                flow.min_seg_size_fwd = l4_hdr_len

            if payload_len >= 1:
                flow.act_data_pkt_fwd += 1

            if pkt.protocol == IP_PROTO_TCP and flow.init_win_fwd == -1 and pkt.tcp_window >= 0:
                flow.init_win_fwd = int(pkt.tcp_window)
        else:
            if flow.last_bwd_ts is not None:
                if pkt.timestamp >= flow.last_bwd_ts:
                    bwd_iat_us = (pkt.timestamp - flow.last_bwd_ts) * 1_000_000.0
                    flow.bwd_iat_stats.update(bwd_iat_us)
                    flow.last_bwd_ts = pkt.timestamp
            else:
                flow.last_bwd_ts = pkt.timestamp

            flow.bwd_len_stats.update(payload_len)
            flow.bwd_header_bytes += l4_hdr_len

            if pkt.protocol == IP_PROTO_TCP and flow.init_win_bwd == -1 and pkt.tcp_window >= 0:
                flow.init_win_bwd = int(pkt.tcp_window)

        # 3. TCP Flags & Teardown Tracking
        if pkt.protocol == IP_PROTO_TCP:
            flags = pkt.tcp_flags
            if flags & TCP_FIN:
                flow.fin_count += 1
                if is_fwd:
                    flow.tcp_fin_fwd = True
                else:
                    flow.tcp_fin_bwd = True
            if flags & TCP_SYN:
                flow.syn_count += 1
            if flags & TCP_RST:
                flow.rst_count += 1
                flow.tcp_rst_seen = True
            if flags & TCP_PSH:
                flow.psh_count += 1
                if is_fwd:
                    flow.fwd_psh_flags += 1
            if flags & TCP_ACK:
                flow.ack_count += 1
            if flags & TCP_URG:
                flow.urg_count += 1
                if is_fwd:
                    flow.fwd_urg_flags += 1
            if flags & TCP_CWR:
                flow.cwe_count += 1
            if flags & TCP_ECE:
                flow.ece_count += 1

        # 4. Ephemeral Packet Telemetry (entropy scalar & fragment flag only)
        flow.entropy_stats.update(pkt.payload_entropy)
        if pkt.is_first_fragment:
            flow.has_first_fragment = True

    def _finalize_flow(self, flow: FlowState, termination_reason: str) -> AssembledFlow:
        duration_us = max(0.0, (flow.last_ts - flow.first_ts) * 1_000_000.0)
        duration_sec = duration_us / 1_000_000.0

        n_fwd = flow.fwd_len_stats.count
        n_bwd = flow.bwd_len_stats.count
        total_pkts = n_fwd + n_bwd

        sum_fwd_bytes = flow.fwd_len_stats.total
        sum_bwd_bytes = flow.bwd_len_stats.total
        total_bytes = sum_fwd_bytes + sum_bwd_bytes

        # Safe rate calculations (guarded against Duration == 0)
        if duration_sec > 0.0:
            flow_bytes_s = total_bytes / duration_sec
            flow_pkts_s = total_pkts / duration_sec
            fwd_pkts_s = n_fwd / duration_sec
            bwd_pkts_s = n_bwd / duration_sec
        else:
            flow_bytes_s = 0.0
            flow_pkts_s = 0.0
            fwd_pkts_s = 0.0
            bwd_pkts_s = 0.0

        avg_pkt_size = (total_bytes / total_pkts) if total_pkts > 0 else 0.0
        down_up_ratio = float(n_bwd // n_fwd) if n_fwd > 0 else 0.0
        min_seg_fwd = float(flow.min_seg_size_fwd) if flow.min_seg_size_fwd is not None else 0.0

        raw_features: Dict[str, float] = {
            "Destination Port": float(flow.bwd_port if flow.protocol != IP_PROTO_ICMP else 0),
            "Flow Duration": float(duration_us),
            "Total Fwd Packets": float(n_fwd),
            "Total Backward Packets": float(n_bwd),
            "Total Length of Fwd Packets": float(sum_fwd_bytes),
            "Total Length of Bwd Packets": float(sum_bwd_bytes),
            "Fwd Packet Length Max": float(flow.fwd_len_stats.max_val if n_fwd > 0 else 0.0),
            "Fwd Packet Length Min": float(flow.fwd_len_stats.min_val if n_fwd > 0 else 0.0),
            "Fwd Packet Length Mean": float(flow.fwd_len_stats.mean if n_fwd > 0 else 0.0),
            "Fwd Packet Length Std": float(flow.fwd_len_stats.std),
            "Bwd Packet Length Max": float(flow.bwd_len_stats.max_val if n_bwd > 0 else 0.0),
            "Bwd Packet Length Min": float(flow.bwd_len_stats.min_val if n_bwd > 0 else 0.0),
            "Bwd Packet Length Mean": float(flow.bwd_len_stats.mean if n_bwd > 0 else 0.0),
            "Bwd Packet Length Std": float(flow.bwd_len_stats.std),
            "Flow Bytes/s": float(flow_bytes_s),
            "Flow Packets/s": float(flow_pkts_s),
            "Flow IAT Mean": float(flow.flow_iat_stats.mean if flow.flow_iat_stats.count > 0 else 0.0),
            "Flow IAT Std": float(flow.flow_iat_stats.std),
            "Flow IAT Max": float(flow.flow_iat_stats.max_val if flow.flow_iat_stats.count > 0 else 0.0),
            "Flow IAT Min": float(flow.flow_iat_stats.min_val if flow.flow_iat_stats.count > 0 else 0.0),
            "Fwd IAT Total": float(flow.fwd_iat_stats.total if flow.fwd_iat_stats.count > 0 else 0.0),
            "Fwd IAT Mean": float(flow.fwd_iat_stats.mean if flow.fwd_iat_stats.count > 0 else 0.0),
            "Fwd IAT Std": float(flow.fwd_iat_stats.std),
            "Fwd IAT Max": float(flow.fwd_iat_stats.max_val if flow.fwd_iat_stats.count > 0 else 0.0),
            "Fwd IAT Min": float(flow.fwd_iat_stats.min_val if flow.fwd_iat_stats.count > 0 else 0.0),
            "Bwd IAT Total": float(flow.bwd_iat_stats.total if flow.bwd_iat_stats.count > 0 else 0.0),
            "Bwd IAT Mean": float(flow.bwd_iat_stats.mean if flow.bwd_iat_stats.count > 0 else 0.0),
            "Bwd IAT Std": float(flow.bwd_iat_stats.std),
            "Bwd IAT Max": float(flow.bwd_iat_stats.max_val if flow.bwd_iat_stats.count > 0 else 0.0),
            "Bwd IAT Min": float(flow.bwd_iat_stats.min_val if flow.bwd_iat_stats.count > 0 else 0.0),
            "Fwd PSH Flags": float(flow.fwd_psh_flags),
            "Fwd URG Flags": float(flow.fwd_urg_flags),
            "Fwd Header Length": float(flow.fwd_header_bytes),
            "Bwd Header Length": float(flow.bwd_header_bytes),
            "Fwd Packets/s": float(fwd_pkts_s),
            "Bwd Packets/s": float(bwd_pkts_s),
            "Min Packet Length": float(flow.all_len_stats.min_val if total_pkts > 0 else 0.0),
            "Max Packet Length": float(flow.all_len_stats.max_val if total_pkts > 0 else 0.0),
            "Packet Length Mean": float(flow.all_len_stats.mean if total_pkts > 0 else 0.0),
            "Packet Length Std": float(flow.all_len_stats.std),
            "Packet Length Variance": float(flow.all_len_stats.variance),
            "FIN Flag Count": float(flow.fin_count),
            "SYN Flag Count": float(flow.syn_count),
            "RST Flag Count": float(flow.rst_count),
            "PSH Flag Count": float(flow.psh_count),
            "ACK Flag Count": float(flow.ack_count),
            "URG Flag Count": float(flow.urg_count),
            "CWE Flag Count": float(flow.cwe_count),
            "ECE Flag Count": float(flow.ece_count),
            "Down/Up Ratio": float(down_up_ratio),
            "Average Packet Size": float(avg_pkt_size),
            "Avg Fwd Segment Size": float(flow.fwd_len_stats.mean if n_fwd > 0 else 0.0),
            "Avg Bwd Segment Size": float(flow.bwd_len_stats.mean if n_bwd > 0 else 0.0),
            "Fwd Header Length.1": float(flow.fwd_header_bytes),
            "Subflow Fwd Packets": float(n_fwd),
            "Subflow Fwd Bytes": float(sum_fwd_bytes),
            "Subflow Bwd Packets": float(n_bwd),
            "Subflow Bwd Bytes": float(sum_bwd_bytes),
            "Init_Win_bytes_forward": float(flow.init_win_fwd),
            "Init_Win_bytes_backward": float(flow.init_win_bwd),
            "act_data_pkt_fwd": float(flow.act_data_pkt_fwd),
            "min_seg_size_forward": float(min_seg_fwd),
            "Active Mean": float(flow.active_stats.mean if flow.active_stats.count > 0 else 0.0),
            "Active Std": float(flow.active_stats.std),
            "Active Max": float(flow.active_stats.max_val if flow.active_stats.count > 0 else 0.0),
            "Active Min": float(flow.active_stats.min_val if flow.active_stats.count > 0 else 0.0),
            "Idle Mean": float(flow.idle_stats.mean if flow.idle_stats.count > 0 else 0.0),
            "Idle Std": float(flow.idle_stats.std),
            "Idle Max": float(flow.idle_stats.max_val if flow.idle_stats.count > 0 else 0.0),
            "Idle Min": float(flow.idle_stats.min_val if flow.idle_stats.count > 0 else 0.0),
        }

        # Enforce exact manifest order and strict finiteness
        ordered_features: Dict[str, float] = {}
        for name in EXPECTED_FEATURE_NAMES:
            val = raw_features[name]
            ordered_features[name] = val if math.isfinite(val) else 0.0

        # Completeness and lifecycle metadata
        is_forced_split = termination_reason in ("eviction_lru", "active_timeout")
        if termination_reason in ("tcp_fin", "tcp_rst", "idle_timeout"):
            is_complete = (
                not flow.starts_mid_session
                and (flow.protocol != IP_PROTO_TCP or flow.tcp_rst_seen or (flow.tcp_fin_fwd and flow.tcp_fin_bwd))
            )
            if termination_reason == "idle_timeout" and flow.protocol in (IP_PROTO_UDP, IP_PROTO_ICMP):
                is_complete = True
        else:
            is_complete = False

        metadata: Dict[str, Any] = {
            "flow_id": flow.flow_id,
            "src_ip": flow.fwd_ip,
            "src_port": flow.fwd_port,
            "dst_ip": flow.bwd_ip,
            "dst_port": flow.bwd_port,
            "protocol": flow.protocol,
            "start_ts": flow.first_ts,
            "end_ts": flow.last_ts,
            "packet_count": total_pkts,
            "termination_reason": termination_reason,
            "is_complete": is_complete,
            "is_forced_split": is_forced_split,
            "session_sequence": flow.session_sequence,
            "starts_mid_session": flow.starts_mid_session,
            "out_of_order_packets": flow.out_of_order_packets,
        }

        packet_telemetry: Dict[str, Any] = {
            "entropy_mean": float(flow.entropy_stats.mean if flow.entropy_stats.count > 0 else 0.0),
            "entropy_max": float(flow.entropy_stats.max_val if flow.entropy_stats.count > 0 else 0.0),
            "entropy_min": float(flow.entropy_stats.min_val if flow.entropy_stats.count > 0 else 0.0),
            "entropy_std": float(flow.entropy_stats.std),
            "has_first_fragment": flow.has_first_fragment,
        }

        # Update diagnostics counters
        self.diagnostics.total_flows_emitted += 1
        if termination_reason == "idle_timeout":
            self.diagnostics.flows_closed_idle_timeout += 1
        elif termination_reason == "active_timeout":
            self.diagnostics.flows_closed_active_timeout += 1
        elif termination_reason == "tcp_fin":
            self.diagnostics.flows_closed_tcp_fin += 1
        elif termination_reason == "tcp_rst":
            self.diagnostics.flows_closed_tcp_rst += 1
        elif termination_reason == "eviction_lru":
            self.diagnostics.flows_closed_eviction += 1
        elif termination_reason == "eof":
            self.diagnostics.flows_closed_eof += 1

        return AssembledFlow(
            features=ordered_features,
            metadata=metadata,
            packet_telemetry=packet_telemetry,
        )

    @staticmethod
    def _validate_packet(pkt: ParsedPacket) -> None:
        """
        Validates ParsedPacket inputs upfront before mutating state or diagnostics.
        Rejects non-finite timestamps, non-finite entropy, and negative payload lengths.
        """
        if (
            not isinstance(pkt.timestamp, (int, float))
            or isinstance(pkt.timestamp, bool)
            or not math.isfinite(pkt.timestamp)
        ):
            raise ValueError(f"Invalid packet timestamp: {pkt.timestamp!r}. Must be finite.")
        if pkt.payload_len < 0:
            raise ValueError(f"Invalid packet payload_len: {pkt.payload_len!r}. Must be >= 0.")
        if (
            not isinstance(pkt.payload_entropy, (int, float))
            or isinstance(pkt.payload_entropy, bool)
            or not math.isfinite(pkt.payload_entropy)
        ):
            raise ValueError(f"Invalid packet payload_entropy: {pkt.payload_entropy!r}. Must be finite.")

    def _record_closed_tcp_tail(self, key: CanonicalKey, closed_ts: float) -> None:
        """Records a bounded tombstone for a recently tcp_fin-closed flow."""
        if self.close_tail_sec <= 0.0:
            return
        self._closed_tcp_tails[key] = closed_ts
        self._closed_tcp_tails.move_to_end(key)
        while len(self._closed_tcp_tails) > self.max_closed_tails:
            self._closed_tcp_tails.popitem(last=False)

    def _sweep_closed_tails(self, current_ts: float) -> None:
        """O(1)-amortized cleanup of expired TCP close-tail tombstones."""
        while self._closed_tcp_tails:
            oldest_key, closed_ts = next(iter(self._closed_tcp_tails.items()))
            if (current_ts - closed_ts) > self.close_tail_sec:
                self._closed_tcp_tails.pop(oldest_key)
            else:
                break

    def _should_absorb_close_tail(self, key: CanonicalKey, pkt: ParsedPacket) -> bool:
        """
        Determines whether a packet belongs to the tail of a recently tcp_fin-closed flow.
        Absorbs ONLY delayed pure ACK-only packets (payload_len == 0, ACK set, no SYN/FIN/RST/PSH/URG)
        within `close_tail_sec`. New SYNs, data packets, or packets after expiry clear the tombstone.
        """
        closed_ts = self._closed_tcp_tails.get(key)
        if closed_ts is None:
            return False

        # Expired tombstone -> remove and allow new flow
        if (pkt.timestamp - closed_ts) > self.close_tail_sec:
            self._closed_tcp_tails.pop(key, None)
            return False

        # Significantly earlier out-of-order packet -> do not swallow
        if pkt.timestamp < (closed_ts - self.close_tail_sec):
            return False

        is_pure_ack_only = (
            pkt.protocol == IP_PROTO_TCP
            and pkt.payload_len == 0
            and (pkt.tcp_flags & TCP_ACK) != 0
            and (pkt.tcp_flags & (TCP_SYN | TCP_FIN | TCP_RST | TCP_PSH | TCP_URG)) == 0
        )
        if is_pure_ack_only:
            # Keep LRU warm without extending original closed_ts deadline
            self._closed_tcp_tails.move_to_end(key)
            return True

        # New SYN, RST, FIN, or payload-bearing packet invalidates the old close-tail tombstone
        self._closed_tcp_tails.pop(key, None)
        return False

    def _sweep_pending_fins(self, current_ts: float) -> List[AssembledFlow]:
        """O(1)-amortized check of flows waiting on TCP 4-way teardown final ACK."""
        emitted: List[AssembledFlow] = []
        while self._fin_pending_keys:
            oldest_key, fin_ts = next(iter(self._fin_pending_keys.items()))
            if (current_ts - fin_ts) > self.fin_linger_sec:
                self._fin_pending_keys.pop(oldest_key)
                flow = self._active_flows.pop(oldest_key, None)
                if flow is not None:
                    self._record_closed_tcp_tail(oldest_key, flow.last_ts)
                    emitted.append(self._finalize_flow(flow, termination_reason="tcp_fin"))
            else:
                break
        return emitted

    def _sweep_idle_head(self, current_ts: float) -> List[AssembledFlow]:
        """O(1)-amortized LRU head eviction for idle timeouts on sparse streams."""
        emitted: List[AssembledFlow] = []
        while self._active_flows:
            oldest_key, oldest_flow = next(iter(self._active_flows.items()))
            if (current_ts - oldest_flow.last_ts) > self.idle_timeout_sec:
                self._active_flows.pop(oldest_key)
                self._fin_pending_keys.pop(oldest_key, None)
                emitted.append(self._finalize_flow(oldest_flow, termination_reason="idle_timeout"))
            else:
                break
        return emitted

    def _sweep_expired(self, current_ts: float) -> List[AssembledFlow]:
        """Full scan expiring active flows exceeding idle timeout, pending FIN linger, or active lifetime cap."""
        emitted: List[AssembledFlow] = []
        expired: List[Tuple[CanonicalKey, str]] = []

        for key, flow in self._active_flows.items():
            if (current_ts - flow.last_ts) > self.idle_timeout_sec:
                expired.append((key, "idle_timeout"))
            elif (
                flow.fin_close_pending
                and flow.fin_pending_ts is not None
                and (current_ts - flow.fin_pending_ts) > self.fin_linger_sec
            ):
                expired.append((key, "tcp_fin"))
            elif (current_ts - flow.first_ts) > self.active_timeout_sec:
                expired.append((key, "active_timeout"))

        for key, reason in expired:
            flow = self._active_flows.pop(key)
            self._fin_pending_keys.pop(key, None)
            if reason == "tcp_fin":
                self._record_closed_tcp_tail(key, flow.last_ts)
            emitted.append(self._finalize_flow(flow, termination_reason=reason))

        if self._last_sweep_ts is None or current_ts > self._last_sweep_ts:
            self._last_sweep_ts = current_ts
        return emitted

    def sweep_expired(self, current_ts: float) -> List[AssembledFlow]:
        """
        Clock-driven expiration sweep for quiet periods when no new packets arrive.
        Expires flows matching idle timeout, pending FIN linger, or active lifetime cap,
        and cleans up expired TCP close-tail tombstones without emitting duplicates.
        Rejects invalid or non-finite timestamps without mutating assembler state.
        """
        if (
            not isinstance(current_ts, (int, float))
            or isinstance(current_ts, bool)
            or not math.isfinite(current_ts)
            or current_ts < 0.0
        ):
            raise ValueError(
                f"Invalid sweep timestamp: {current_ts!r}. Must be a finite non-negative number."
            )

        ts = float(current_ts)
        if self._closed_tcp_tails:
            self._sweep_closed_tails(ts)
        return self._sweep_expired(ts)

    def process_packet(self, pkt: ParsedPacket) -> List[AssembledFlow]:
        """
        Ingests a single ParsedPacket and returns any flows completed by timeouts,
        TCP teardowns, or zero-loss LRU capacity eviction.
        """
        # 0. Strict input validation before mutating any state or diagnostics
        self._validate_packet(pkt)

        self.diagnostics.total_packets_processed += 1
        emitted: List[AssembledFlow] = []

        # Maintain monotonic stream high-water timestamp for consistent sweeps
        if self._stream_high_water_ts is None or pkt.timestamp > self._stream_high_water_ts:
            self._stream_high_water_ts = pkt.timestamp
        if self._last_sweep_ts is None:
            self._last_sweep_ts = self._stream_high_water_ts

        high_water_ts = self._stream_high_water_ts

        # Bounded expiration checks: O(1) pending-FIN, head idle, close-tail cleanup, plus periodic full sweep
        if self._fin_pending_keys:
            emitted.extend(self._sweep_pending_fins(high_water_ts))
        if self._closed_tcp_tails:
            self._sweep_closed_tails(high_water_ts)
        emitted.extend(self._sweep_idle_head(high_water_ts))

        if (
            self.diagnostics.total_packets_processed % self.sweep_interval_packets == 0
            or (high_water_ts - self._last_sweep_ts) > self.idle_timeout_sec
        ):
            emitted.extend(self._sweep_expired(high_water_ts))

        key = build_canonical_key(pkt)
        existing = self._active_flows.get(key)

        # 1. Check expiration / lifetime cap / FIN-linger on existing flow before applying packet
        if existing is not None:
            if (pkt.timestamp - existing.last_ts) > self.idle_timeout_sec:
                self._active_flows.pop(key)
                self._fin_pending_keys.pop(key, None)
                emitted.append(self._finalize_flow(existing, termination_reason="idle_timeout"))
                existing = None
            elif existing.fin_close_pending and (
                (existing.fin_pending_ts is not None and (pkt.timestamp - existing.fin_pending_ts) > self.fin_linger_sec)
                or (pkt.protocol == IP_PROTO_TCP and (pkt.tcp_flags & TCP_SYN) != 0)
            ):
                self._active_flows.pop(key)
                self._fin_pending_keys.pop(key, None)
                self._record_closed_tcp_tail(key, existing.last_ts)
                emitted.append(self._finalize_flow(existing, termination_reason="tcp_fin"))
                existing = None
            elif (pkt.timestamp - existing.first_ts) > self.active_timeout_sec:
                self._active_flows.pop(key)
                self._fin_pending_keys.pop(key, None)
                emitted.append(self._finalize_flow(existing, termination_reason="active_timeout"))
                existing = None

        # 1b. Close-tail protection: absorb delayed duplicate ACK-only packets of recently closed flows
        if existing is None and self._should_absorb_close_tail(key, pkt):
            self.diagnostics.close_tail_packets_absorbed += 1
            return emitted

        # 2. Update existing flow or allocate new one (with zero-loss LRU eviction)
        was_fin_pending = False
        if existing is not None:
            was_fin_pending = existing.fin_close_pending
            self._update_flow_with_packet(existing, pkt, is_first_packet=False)
            self._active_flows.move_to_end(key)
            flow = existing
        else:
            while len(self._active_flows) >= self.max_active_flows:
                oldest_key, oldest_flow = self._active_flows.popitem(last=False)
                self._fin_pending_keys.pop(oldest_key, None)
                self.diagnostics.eviction_warning = True
                emitted.append(self._finalize_flow(oldest_flow, termination_reason="eviction_lru"))

            flow = self._create_flow_state(key, pkt)
            self._active_flows[key] = flow

        # 3. Check TCP connection teardown state transitions
        if flow.protocol == IP_PROTO_TCP:
            if flow.tcp_rst_seen:
                self._active_flows.pop(key)
                self._fin_pending_keys.pop(key, None)
                emitted.append(self._finalize_flow(flow, termination_reason="tcp_rst"))
            elif was_fin_pending and ((pkt.tcp_flags & TCP_FIN) == 0) and ((pkt.tcp_flags & TCP_ACK) != 0):
                # Final ACK completing 4-way teardown closes the flow cleanly and activates close-tail protection
                self._active_flows.pop(key)
                self._fin_pending_keys.pop(key, None)
                self._record_closed_tcp_tail(key, max(flow.last_ts, pkt.timestamp))
                emitted.append(self._finalize_flow(flow, termination_reason="tcp_fin"))
            elif (not flow.fin_close_pending) and flow.tcp_fin_fwd and flow.tcp_fin_bwd:
                # Both FINs observed; enter pending-close state to absorb the final ACK
                flow.fin_close_pending = True
                flow.fin_pending_ts = max(flow.last_ts, pkt.timestamp)
                self._fin_pending_keys[key] = flow.fin_pending_ts
                self._fin_pending_keys.move_to_end(key)

        return emitted

    def flush(self) -> List[AssembledFlow]:
        """Finalizes and emits all remaining active flows at End-Of-File (EOF)."""
        emitted: List[AssembledFlow] = []
        while self._active_flows:
            key, flow = self._active_flows.popitem(last=False)
            self._fin_pending_keys.pop(key, None)
            emitted.append(self._finalize_flow(flow, termination_reason="eof"))
        self._closed_tcp_tails.clear()
        return emitted

    def process_stream(
        self, packets: Iterable[ParsedPacket]
    ) -> Generator[AssembledFlow, None, None]:
        """
        Streams ParsedPacket objects through assembly and yields AssembledFlow instances
        incrementally, concluding with an EOF flush of all remaining active flows.
        """
        for pkt in packets:
            for finished in self.process_packet(pkt):
                yield finished
        for remaining in self.flush():
            yield remaining
