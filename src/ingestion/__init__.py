"""
Network Traffic Ingestion & Packet Processing Subsystem.

Phase 1 of SIH26153 implementation:
- Offline PCAP and PCAPNG stream decoding
- Ephemeral packet-level feature extraction (Shannon entropy, timing dynamics)
- In-memory bi-directional flow reconstruction conforming to CICFlowMeter 70-feature manifest
"""

from src.ingestion.flow_assembler import (
    FlowAssembler,
    FlowState,
    AssembledFlow,
    AssemblerDiagnostics,
    OnlineStats,
    EXPECTED_FEATURE_NAMES,
    build_canonical_key,
)
from src.ingestion.pcap_parser import (
    PcapStreamReader,
    ParsedPacket,
    PcapDiagnostics,
    calculate_shannon_entropy,
    PcapParserError,
    InvalidPcapHeaderError,
    UnsupportedLinkTypeError,
    CorruptedPacketError,
    SUPPORTED_LINK_TYPES,
)

__all__ = [
    "FlowAssembler",
    "FlowState",
    "AssembledFlow",
    "AssemblerDiagnostics",
    "OnlineStats",
    "EXPECTED_FEATURE_NAMES",
    "build_canonical_key",
    "PcapStreamReader",
    "ParsedPacket",
    "PcapDiagnostics",
    "calculate_shannon_entropy",
    "PcapParserError",
    "InvalidPcapHeaderError",
    "UnsupportedLinkTypeError",
    "CorruptedPacketError",
    "SUPPORTED_LINK_TYPES",
]
