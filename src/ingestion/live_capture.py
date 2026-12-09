"""
Windows Live Wi-Fi Packet Capture Subsystem (Task 4B).

Captures live packets from Windows Npcap 1.90 (`wpcap.dll`) interfaces via Python `ctypes`,
correlates NPF device GUIDs with Windows friendly adapter metadata (`iphlpapi.dll`),
and streams frames directly through the shared `pcap_parser.decode_raw_packet()` pipeline
to yield `ParsedPacket` records without storing raw payloads or adding external dependencies.

Privacy & Safety Guarantees:
- Zero disk writes and zero raw frame/payload retention outside single-packet decoding
- Validates capture link types against `SUPPORTED_LINK_TYPES` before reading packets
- Thread-safe `stop()` via `threading.Event` + `pcap_breakloop()` and deterministic cleanup
"""

from dataclasses import asdict, dataclass, field
import ctypes
from ctypes import wintypes
import ipaddress
import os
from pathlib import Path
import socket
import sys
import threading
import time
from typing import Any, Dict, Generator, List, Optional, Protocol, Tuple

from src.ingestion.pcap_parser import (
    DLT_EN10MB,
    DLT_LINUX_SLL2,
    PcapDiagnostics,
    PcapParserError,
    ParsedPacket,
    SUPPORTED_LINK_TYPES,
    UnsupportedLinkTypeError,
    decode_raw_packet,
)


# =============================================================================
# Windows / Npcap Constants & ABI Structures
# =============================================================================

NPCAP_DLL_DIR = Path(r"C:\Windows\System32\Npcap")
AF_INET = 2
IF_TYPE_ETHERNET_CSMACD = 6
IF_TYPE_SOFTWARE_LOOPBACK = 24
IF_TYPE_IEEE80211 = 71
IF_OPER_STATUS_UP = 1

PCAP_ERRBUF_SIZE = 256
PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF

# pcap_if_t flags
PCAP_IF_LOOPBACK = 0x00000001
PCAP_IF_UP = 0x00000002
PCAP_IF_RUNNING = 0x00000004
PCAP_IF_WIRELESS = 0x00000008

# pcap_next_ex return codes
PCAP_NEXT_EX_PACKET = 1
PCAP_NEXT_EX_TIMEOUT = 0
PCAP_NEXT_EX_ERROR = -1
PCAP_NEXT_EX_BREAKLOOP = -2

# pcap_activate status codes (warnings > 0, errors < 0)
PCAP_ERROR_NO_SUCH_DEVICE = -5
PCAP_ERROR_PERM_DENIED = -8
PCAP_ERROR_IFACE_NOT_UP = -9

# Unsupported raw 802.11 link types (when monitor mode is enabled externally)
DLT_IEEE802_11 = 105
DLT_IEEE802_11_RADIO = 127

DEFAULT_SNAPLEN = 65535
DEFAULT_READ_TIMEOUT_MS = 250
DEFAULT_BUFFER_SIZE_BYTES = 4 * 1024 * 1024  # 4 MiB Npcap kernel ring buffer


class WindowsTimeval(ctypes.Structure):
    """Windows LLP64 `struct timeval` used inside Npcap/WinPcap `pcap_pkthdr` (8 bytes)."""
    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_long),
    ]


class PcapPkthdr(ctypes.Structure):
    """Npcap `struct pcap_pkthdr` (16 bytes on both 32-bit and 64-bit Windows)."""
    _fields_ = [
        ("ts", WindowsTimeval),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


class PcapStat(ctypes.Structure):
    """Npcap `struct pcap_stat` capture counters."""
    _fields_ = [
        ("ps_recv", ctypes.c_uint),
        ("ps_drop", ctypes.c_uint),
        ("ps_ifdrop", ctypes.c_uint),
    ]


class BpfProgram(ctypes.Structure):
    """libpcap/Npcap `struct bpf_program`."""
    _fields_ = [
        ("bf_len", ctypes.c_uint),
        ("bf_insns", ctypes.c_void_p),
    ]


class SockaddrHeader(ctypes.Structure):
    """Generic `struct sockaddr` header for family inspection."""
    _fields_ = [
        ("sa_family", ctypes.c_ushort),
        ("sa_data", ctypes.c_char * 14),
    ]


class SockaddrIn(ctypes.Structure):
    """IPv4 `struct sockaddr_in`."""
    _fields_ = [
        ("sin_family", ctypes.c_ushort),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_char * 8),
    ]


class PcapAddr(ctypes.Structure):
    """Npcap `struct pcap_addr` linked list node."""
    pass


PcapAddr._fields_ = [
    ("next", ctypes.POINTER(PcapAddr)),
    ("addr", ctypes.POINTER(SockaddrHeader)),
    ("netmask", ctypes.POINTER(SockaddrHeader)),
    ("broadaddr", ctypes.POINTER(SockaddrHeader)),
    ("dstaddr", ctypes.POINTER(SockaddrHeader)),
]


class PcapIf(ctypes.Structure):
    """Npcap `struct pcap_if` linked list node."""
    pass


PcapIf._fields_ = [
    ("next", ctypes.POINTER(PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.POINTER(PcapAddr)),
    ("flags", ctypes.c_uint),
]


class _IpAdapterAlignmentStruct(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
    ]


class _IpAdapterAlignment(ctypes.Union):
    _fields_ = [
        ("Alignment", ctypes.c_uint64),
        ("_s", _IpAdapterAlignmentStruct),
    ]


class IpAdapterAddresses(ctypes.Structure):
    """Prefix subset of Windows `IP_ADAPTER_ADDRESSES_LH` for adapter metadata."""
    pass


IpAdapterAddresses._fields_ = [
    ("Alignment", _IpAdapterAlignment),
    ("Next", ctypes.POINTER(IpAdapterAddresses)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.c_void_p),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wintypes.DWORD),
    ("Flags", wintypes.DWORD),
    ("Mtu", wintypes.DWORD),
    ("IfType", wintypes.DWORD),
    ("OperStatus", ctypes.c_int),
]


# =============================================================================
# Exceptions
# =============================================================================

class LiveCaptureError(PcapParserError):
    """Base exception for all live packet capture failures."""
    pass


class NpcapNotAvailableError(LiveCaptureError):
    """Raised when Npcap (`wpcap.dll`) is missing or cannot be initialized on this host."""
    pass


class InterfaceNotFoundError(LiveCaptureError):
    """Raised when the requested interface or an active Wi-Fi adapter cannot be found."""
    pass


class InterfaceAccessError(LiveCaptureError):
    """Raised when Npcap lacks permission or hardware access to open the adapter."""
    pass


class UnsupportedLiveLinkTypeError(UnsupportedLinkTypeError, LiveCaptureError):
    """Raised when a live interface uses an unsupported link-layer format."""
    pass


class CaptureSessionError(LiveCaptureError):
    """Raised when activating, filtering, or reading a live capture session fails."""
    pass


# =============================================================================
# Interface & Diagnostics Data Structures
# =============================================================================

@dataclass(frozen=True)
class WindowsAdapterMeta:
    """Adapter metadata queried from Windows IP Helper (`GetAdaptersAddresses`)."""
    guid: str
    friendly_name: str
    description: str
    if_type: int
    oper_status: int


@dataclass(frozen=True)
class NetworkInterfaceInfo:
    """Normalized Npcap + Windows adapter descriptor."""
    name: str
    description: str
    friendly_name: str = ""
    guid: str = ""
    flags: int = 0
    if_type: Optional[int] = None
    oper_status: Optional[int] = None
    ipv4_addresses: Tuple[str, ...] = ()
    ipv4_subnets: Tuple[str, ...] = ()
    is_loopback: bool = False
    is_up: bool = False
    is_running: bool = False
    is_wifi: bool = False
    is_virtual: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RawCapturedFrame:
    """Internal raw frame carrier used between backend and live decoder."""
    timestamp: float
    data: bytes


@dataclass
class LiveCaptureDiagnostics:
    """Telemetry, error accounting, and kernel ring stats for a live capture session."""
    interface_name: str = ""
    interface_description: str = ""
    friendly_name: str = ""
    npcap_version: str = ""
    link_type: int = DLT_EN10MB
    link_type_name: str = ""
    promiscuous: bool = False
    snaplen: int = DEFAULT_SNAPLEN
    read_timeout_ms: int = DEFAULT_READ_TIMEOUT_MS
    bpf_filter: Optional[str] = None
    packet_diagnostics: PcapDiagnostics = field(default_factory=PcapDiagnostics)
    timeouts_observed: int = 0
    packets_yielded: int = 0
    kernel_packets_received: int = 0
    kernel_packets_dropped: int = 0
    interface_packets_dropped: int = 0
    stopped_by_user: bool = False
    stop_reason: str = ""
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = {
            "interface_name": self.interface_name,
            "interface_description": self.interface_description,
            "friendly_name": self.friendly_name,
            "npcap_version": self.npcap_version,
            "link_type": self.link_type,
            "link_type_name": self.link_type_name,
            "promiscuous": self.promiscuous,
            "snaplen": self.snaplen,
            "read_timeout_ms": self.read_timeout_ms,
            "bpf_filter": self.bpf_filter,
            "timeouts_observed": self.timeouts_observed,
            "packets_yielded": self.packets_yielded,
            "kernel_packets_received": self.kernel_packets_received,
            "kernel_packets_dropped": self.kernel_packets_dropped,
            "interface_packets_dropped": self.interface_packets_dropped,
            "stopped_by_user": self.stopped_by_user,
            "stop_reason": self.stop_reason,
            "warnings": list(self.warnings),
            "packet_diagnostics": self.packet_diagnostics.to_dict(),
        }
        return data


# =============================================================================
# Backend Abstraction (Npcap `ctypes` + Mockable Interface)
# =============================================================================

@dataclass(frozen=True)
class RawPcapDevice:
    """Raw Npcap device entry prior to Windows adapter enrichment."""
    name: str
    description: str
    flags: int
    ipv4_addresses: Tuple[str, ...] = ()
    ipv4_subnets: Tuple[str, ...] = ()


class LiveCaptureBackend(Protocol):
    """Protocol abstracting Npcap operations for clean hardware/mock separation."""

    def get_version(self) -> str: ...
    def list_devices(self) -> List[RawPcapDevice]: ...
    def list_windows_adapters(self) -> Dict[str, WindowsAdapterMeta]: ...
    def open_capture(
        self,
        device_name: str,
        snaplen: int,
        promiscuous: bool,
        timeout_ms: int,
        buffer_size_bytes: int,
        bpf_filter: Optional[str],
    ) -> Tuple[Any, int, List[str]]: ...
    def next_packet(self, handle: Any) -> Tuple[int, Optional[RawCapturedFrame], Optional[str]]: ...
    def breakloop(self, handle: Any) -> None: ...
    def get_stats(self, handle: Any) -> Optional[Tuple[int, int, int]]: ...
    def close_capture(self, handle: Any) -> None: ...


def _extract_guid_from_name(device_name: str) -> str:
    """Extracts uppercase `{GUID}` substring from `\\Device\\NPF_{...}` if present."""
    start = device_name.find("{")
    end = device_name.find("}", start + 1)
    if start != -1 and end != -1:
        return device_name[start:end + 1].upper()
    return ""


def _parse_ipv4_and_subnet(addr_node: PcapAddr) -> Optional[Tuple[str, Optional[str]]]:
    """Extracts dotted-decimal IPv4 address and CIDR subnet from a `PcapAddr` node."""
    if not addr_node.addr:
        return None
    if addr_node.addr.contents.sa_family != AF_INET:
        return None

    sin = ctypes.cast(addr_node.addr, ctypes.POINTER(SockaddrIn)).contents
    ip_str = socket.inet_ntoa(bytes(sin.sin_addr))

    subnet_str: Optional[str] = None
    if addr_node.netmask and addr_node.netmask.contents.sa_family == AF_INET:
        mask_sin = ctypes.cast(addr_node.netmask, ctypes.POINTER(SockaddrIn)).contents
        mask_str = socket.inet_ntoa(bytes(mask_sin.sin_addr))
        try:
            net = ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
            subnet_str = str(net)
        except ValueError:
            subnet_str = None

    return ip_str, subnet_str


class NpcapCtypesBackend:
    """Concrete Windows Npcap (`wpcap.dll`) + `iphlpapi.dll` ctypes backend."""

    def __init__(self, npcap_dir: Path = NPCAP_DLL_DIR):
        if sys.platform != "win32":
            raise NpcapNotAvailableError(
                f"Windows Npcap live capture is only supported on win32, got {sys.platform!r}."
            )

        self._dll_dir_handle = None
        self._wpcap = self._load_wpcap(npcap_dir)
        self._configure_signatures()
        self._iphlpapi = self._load_iphlpapi()

    def _load_wpcap(self, npcap_dir: Path) -> ctypes.CDLL:
        if not npcap_dir.exists():
            raise NpcapNotAvailableError(
                f"Npcap DLL directory not found at '{npcap_dir}'. Please install Npcap 1.90+."
            )

        wpcap_path = npcap_dir / "wpcap.dll"
        if not wpcap_path.exists():
            raise NpcapNotAvailableError(
                f"Npcap library 'wpcap.dll' not found at '{wpcap_path}'."
            )

        try:
            if hasattr(os, "add_dll_directory"):
                self._dll_dir_handle = os.add_dll_directory(str(npcap_dir))
            return ctypes.CDLL(str(wpcap_path))
        except OSError as exc:
            raise NpcapNotAvailableError(
                f"Failed to load Npcap library '{wpcap_path}': {exc}"
            ) from exc

    @staticmethod
    def _load_iphlpapi() -> Optional[ctypes.WinDLL]:
        try:
            dll = ctypes.WinDLL("iphlpapi.dll")
            dll.GetAdaptersAddresses.argtypes = [
                wintypes.ULONG,
                wintypes.ULONG,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.ULONG),
            ]
            dll.GetAdaptersAddresses.restype = wintypes.ULONG
            return dll
        except OSError:
            return None

    def _configure_signatures(self) -> None:
        w = self._wpcap

        w.pcap_lib_version.argtypes = []
        w.pcap_lib_version.restype = ctypes.c_char_p

        w.pcap_findalldevs.argtypes = [
            ctypes.POINTER(ctypes.POINTER(PcapIf)),
            ctypes.c_char_p,
        ]
        w.pcap_findalldevs.restype = ctypes.c_int

        w.pcap_freealldevs.argtypes = [ctypes.POINTER(PcapIf)]
        w.pcap_freealldevs.restype = None

        w.pcap_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        w.pcap_create.restype = ctypes.c_void_p

        w.pcap_set_snaplen.argtypes = [ctypes.c_void_p, ctypes.c_int]
        w.pcap_set_snaplen.restype = ctypes.c_int

        w.pcap_set_promisc.argtypes = [ctypes.c_void_p, ctypes.c_int]
        w.pcap_set_promisc.restype = ctypes.c_int

        w.pcap_set_timeout.argtypes = [ctypes.c_void_p, ctypes.c_int]
        w.pcap_set_timeout.restype = ctypes.c_int

        w.pcap_set_buffer_size.argtypes = [ctypes.c_void_p, ctypes.c_int]
        w.pcap_set_buffer_size.restype = ctypes.c_int

        w.pcap_activate.argtypes = [ctypes.c_void_p]
        w.pcap_activate.restype = ctypes.c_int

        w.pcap_statustostr.argtypes = [ctypes.c_int]
        w.pcap_statustostr.restype = ctypes.c_char_p

        w.pcap_datalink.argtypes = [ctypes.c_void_p]
        w.pcap_datalink.restype = ctypes.c_int

        w.pcap_compile.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(BpfProgram),
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_uint32,
        ]
        w.pcap_compile.restype = ctypes.c_int

        w.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.POINTER(BpfProgram)]
        w.pcap_setfilter.restype = ctypes.c_int

        w.pcap_freecode.argtypes = [ctypes.POINTER(BpfProgram)]
        w.pcap_freecode.restype = None

        w.pcap_next_ex.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(PcapPkthdr)),
            ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
        ]
        w.pcap_next_ex.restype = ctypes.c_int

        w.pcap_breakloop.argtypes = [ctypes.c_void_p]
        w.pcap_breakloop.restype = None

        w.pcap_stats.argtypes = [ctypes.c_void_p, ctypes.POINTER(PcapStat)]
        w.pcap_stats.restype = ctypes.c_int

        w.pcap_close.argtypes = [ctypes.c_void_p]
        w.pcap_close.restype = None

        w.pcap_geterr.argtypes = [ctypes.c_void_p]
        w.pcap_geterr.restype = ctypes.c_char_p

    def _geterr(self, handle: Any) -> str:
        raw = self._wpcap.pcap_geterr(handle)
        return raw.decode("utf-8", errors="replace") if raw else ""

    def _statustostr(self, status: int) -> str:
        raw = self._wpcap.pcap_statustostr(status)
        return raw.decode("utf-8", errors="replace") if raw else f"status {status}"

    def get_version(self) -> str:
        raw = self._wpcap.pcap_lib_version()
        return raw.decode("utf-8", errors="replace") if raw else "Npcap (unknown version)"

    def list_devices(self) -> List[RawPcapDevice]:
        alldevs = ctypes.POINTER(PcapIf)()
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        rc = self._wpcap.pcap_findalldevs(ctypes.byref(alldevs), errbuf)
        if rc != 0:
            err_msg = errbuf.value.decode("utf-8", errors="replace")
            raise InterfaceAccessError(f"pcap_findalldevs failed ({rc}): {err_msg}")

        devices: List[RawPcapDevice] = []
        try:
            cur = alldevs
            while cur:
                node = cur.contents
                name = node.name.decode("utf-8", errors="replace") if node.name else ""
                desc = node.description.decode("utf-8", errors="replace") if node.description else ""
                ips: List[str] = []
                subnets: List[str] = []

                addr_cur = node.addresses
                while addr_cur:
                    parsed = _parse_ipv4_and_subnet(addr_cur.contents)
                    if parsed is not None:
                        ip_str, subnet_str = parsed
                        if ip_str not in ips:
                            ips.append(ip_str)
                        if subnet_str and subnet_str not in subnets:
                            subnets.append(subnet_str)
                    addr_cur = addr_cur.contents.next

                if name:
                    devices.append(
                        RawPcapDevice(
                            name=name,
                            description=desc,
                            flags=int(node.flags),
                            ipv4_addresses=tuple(ips),
                            ipv4_subnets=tuple(subnets),
                        )
                    )
                cur = node.next
        finally:
            if alldevs:
                self._wpcap.pcap_freealldevs(alldevs)

        return devices

    def list_windows_adapters(self) -> Dict[str, WindowsAdapterMeta]:
        if self._iphlpapi is None:
            return {}

        size = wintypes.ULONG(0)
        # First call retrieves required buffer byte count (ERROR_BUFFER_OVERFLOW = 111)
        rc = self._iphlpapi.GetAdaptersAddresses(AF_INET, 0, None, None, ctypes.byref(size))
        if size.value == 0:
            return {}

        buf = ctypes.create_string_buffer(size.value)
        rc = self._iphlpapi.GetAdaptersAddresses(AF_INET, 0, None, buf, ctypes.byref(size))
        if rc != 0:
            return {}

        adapters: Dict[str, WindowsAdapterMeta] = {}
        ptr = ctypes.cast(buf, ctypes.POINTER(IpAdapterAddresses))
        while ptr:
            item = ptr.contents
            guid = item.AdapterName.decode("utf-8", errors="replace").upper() if item.AdapterName else ""
            if guid:
                adapters[guid] = WindowsAdapterMeta(
                    guid=guid,
                    friendly_name=item.FriendlyName or "",
                    description=item.Description or "",
                    if_type=int(item.IfType),
                    oper_status=int(item.OperStatus),
                )
            ptr = item.Next
        return adapters

    def open_capture(
        self,
        device_name: str,
        snaplen: int,
        promiscuous: bool,
        timeout_ms: int,
        buffer_size_bytes: int,
        bpf_filter: Optional[str],
    ) -> Tuple[Any, int, List[str]]:
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        dev_bytes = device_name.encode("utf-8")
        handle = self._wpcap.pcap_create(dev_bytes, errbuf)
        if not handle:
            err_msg = errbuf.value.decode("utf-8", errors="replace")
            raise InterfaceAccessError(f"pcap_create failed for '{device_name}': {err_msg}")

        warnings: List[str] = []
        try:
            if self._wpcap.pcap_set_snaplen(handle, snaplen) != 0:
                raise CaptureSessionError(f"pcap_set_snaplen({snaplen}) failed for '{device_name}'.")
            if self._wpcap.pcap_set_promisc(handle, 1 if promiscuous else 0) != 0:
                raise CaptureSessionError(f"pcap_set_promisc({promiscuous}) failed for '{device_name}'.")
            if self._wpcap.pcap_set_timeout(handle, timeout_ms) != 0:
                raise CaptureSessionError(f"pcap_set_timeout({timeout_ms}) failed for '{device_name}'.")
            if buffer_size_bytes > 0 and self._wpcap.pcap_set_buffer_size(handle, buffer_size_bytes) != 0:
                raise CaptureSessionError(
                    f"pcap_set_buffer_size({buffer_size_bytes}) failed for '{device_name}'."
                )

            act_rc = self._wpcap.pcap_activate(handle)
            if act_rc < 0:
                status_msg = self._statustostr(act_rc)
                detail = self._geterr(handle)
                full_msg = f"Failed to activate capture on '{device_name}': {status_msg}"
                if detail:
                    full_msg = f"{full_msg} ({detail})"
                if act_rc == PCAP_ERROR_NO_SUCH_DEVICE:
                    raise InterfaceNotFoundError(full_msg)
                if act_rc in (PCAP_ERROR_PERM_DENIED, PCAP_ERROR_IFACE_NOT_UP):
                    raise InterfaceAccessError(full_msg)
                raise CaptureSessionError(full_msg)
            if act_rc > 0:
                warnings.append(f"Npcap activation warning ({act_rc}): {self._statustostr(act_rc)}")

            link_type = int(self._wpcap.pcap_datalink(handle))

            if bpf_filter:
                prog = BpfProgram()
                if self._wpcap.pcap_compile(
                    handle,
                    ctypes.byref(prog),
                    bpf_filter.encode("utf-8"),
                    1,
                    PCAP_NETMASK_UNKNOWN,
                ) != 0:
                    raise CaptureSessionError(
                        f"Invalid BPF filter {bpf_filter!r}: {self._geterr(handle)}"
                    )
                try:
                    if self._wpcap.pcap_setfilter(handle, ctypes.byref(prog)) != 0:
                        raise CaptureSessionError(
                            f"Failed to apply BPF filter {bpf_filter!r}: {self._geterr(handle)}"
                        )
                finally:
                    self._wpcap.pcap_freecode(ctypes.byref(prog))

            return handle, link_type, warnings
        except Exception:
            self._wpcap.pcap_close(handle)
            raise

    def next_packet(self, handle: Any) -> Tuple[int, Optional[RawCapturedFrame], Optional[str]]:
        hdr_ptr = ctypes.POINTER(PcapPkthdr)()
        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
        rc = int(self._wpcap.pcap_next_ex(handle, ctypes.byref(hdr_ptr), ctypes.byref(data_ptr)))

        if rc == PCAP_NEXT_EX_PACKET:
            if not hdr_ptr or not data_ptr:
                return PCAP_NEXT_EX_ERROR, None, "Npcap returned null packet header or data pointer."
            hdr = hdr_ptr.contents
            caplen = int(hdr.caplen)
            ts = float(hdr.ts.tv_sec) + (float(hdr.ts.tv_usec) / 1_000_000.0)
            raw_bytes = ctypes.string_at(data_ptr, caplen) if caplen > 0 else b""
            return PCAP_NEXT_EX_PACKET, RawCapturedFrame(timestamp=ts, data=raw_bytes), None

        if rc in (PCAP_NEXT_EX_TIMEOUT, PCAP_NEXT_EX_BREAKLOOP):
            return rc, None, None

        return rc, None, self._geterr(handle) or "Unknown Npcap read failure."

    def breakloop(self, handle: Any) -> None:
        self._wpcap.pcap_breakloop(handle)

    def get_stats(self, handle: Any) -> Optional[Tuple[int, int, int]]:
        stat = PcapStat()
        if self._wpcap.pcap_stats(handle, ctypes.byref(stat)) != 0:
            return None
        return int(stat.ps_recv), int(stat.ps_drop), int(stat.ps_ifdrop)

    def close_capture(self, handle: Any) -> None:
        self._wpcap.pcap_close(handle)


# =============================================================================
# Interface Discovery & Wi-Fi Selection Helpers
# =============================================================================

_WIFI_TEXT_HINTS = ("wi-fi", "wifi", "wireless", "wlan", "802.11")
_VIRTUAL_TEXT_HINTS = ("virtual", "wi-fi direct", "tap-windows", "vpn", "hyper-v", "vmware", "virtualbox")


def _build_interface_info(
    dev: RawPcapDevice,
    win_meta: Optional[WindowsAdapterMeta],
) -> NetworkInterfaceInfo:
    guid = _extract_guid_from_name(dev.name)
    friendly_name = win_meta.friendly_name if win_meta else ""
    description = dev.description or (win_meta.description if win_meta else "")
    if_type = win_meta.if_type if win_meta else None
    oper_status = win_meta.oper_status if win_meta else None

    is_loopback = bool(dev.flags & PCAP_IF_LOOPBACK) or (
        if_type == IF_TYPE_SOFTWARE_LOOPBACK
    ) or ("loopback" in dev.name.lower())

    is_up = bool(dev.flags & PCAP_IF_UP) or (oper_status == IF_OPER_STATUS_UP)
    is_running = bool(dev.flags & PCAP_IF_RUNNING) or (oper_status == IF_OPER_STATUS_UP)

    combined_text = f"{friendly_name} {description}".lower()
    is_virtual = any(hint in combined_text for hint in _VIRTUAL_TEXT_HINTS)
    is_wifi = (
        if_type == IF_TYPE_IEEE80211
        or bool(dev.flags & PCAP_IF_WIRELESS)
        or any(hint in combined_text for hint in _WIFI_TEXT_HINTS)
    ) and not is_loopback

    return NetworkInterfaceInfo(
        name=dev.name,
        description=description,
        friendly_name=friendly_name,
        guid=guid,
        flags=dev.flags,
        if_type=if_type,
        oper_status=oper_status,
        ipv4_addresses=dev.ipv4_addresses,
        ipv4_subnets=dev.ipv4_subnets,
        is_loopback=is_loopback,
        is_up=is_up,
        is_running=is_running,
        is_wifi=is_wifi,
        is_virtual=is_virtual,
    )


def list_capture_interfaces(
    backend: Optional[LiveCaptureBackend] = None,
) -> List[NetworkInterfaceInfo]:
    """Enumerates Npcap-capturable interfaces enriched with Windows adapter metadata."""
    active_backend = backend or NpcapCtypesBackend()
    raw_devices = active_backend.list_devices()
    win_adapters = active_backend.list_windows_adapters()

    interfaces: List[NetworkInterfaceInfo] = []
    for dev in raw_devices:
        guid = _extract_guid_from_name(dev.name)
        meta = win_adapters.get(guid) if guid else None
        interfaces.append(_build_interface_info(dev, meta))
    return interfaces


def select_wifi_interface(
    interface: Optional[str] = None,
    backend: Optional[LiveCaptureBackend] = None,
) -> NetworkInterfaceInfo:
    """
    Resolves either an explicitly named interface (device path, GUID, friendly name, or
    description substring) or automatically selects the active physical Windows Wi-Fi interface.
    """
    interfaces = list_capture_interfaces(backend=backend)
    if not interfaces:
        raise InterfaceNotFoundError("Npcap did not enumerate any capturable network interfaces.")

    if interface is not None:
        query = interface.strip()
        if not query:
            raise ValueError("Interface selector cannot be blank.")
        q_lower = query.lower()

        # 1. Exact matches (Npcap device name, friendly name, GUID, description)
        for info in interfaces:
            if q_lower in {
                info.name.lower(),
                info.friendly_name.lower(),
                info.guid.lower(),
                info.description.lower(),
            } - {""}:
                return info

        # 2. Substring fallback on device name / friendly name / description / GUID
        matches = [
            info for info in interfaces
            if q_lower in info.name.lower()
            or q_lower in info.friendly_name.lower()
            or q_lower in info.description.lower()
            or (info.guid and q_lower in info.guid.lower())
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            # Prefer active non-virtual Wi-Fi among ambiguous substring matches
            matches.sort(
                key=lambda x: (x.is_wifi, not x.is_virtual, x.is_up, bool(x.ipv4_addresses)),
                reverse=True,
            )
            return matches[0]

        exposed = ", ".join(
            f"{i.name} ({i.friendly_name or i.description or 'unknown'})" for i in interfaces
        )
        raise InterfaceNotFoundError(
            f"Requested interface {interface!r} was not found in Npcap interfaces: [{exposed}]."
        )

    # Automatic Wi-Fi selection: require physical/active Wi-Fi candidate first
    wifi_candidates = [info for info in interfaces if info.is_wifi]
    if not wifi_candidates:
        exposed = ", ".join(
            f"{i.name} ({i.friendly_name or i.description or 'unknown'})" for i in interfaces
        )
        raise InterfaceNotFoundError(
            f"No Wi-Fi adapter exposed by Npcap in the current runtime context. "
            f"Available Npcap interfaces: [{exposed}]."
        )

    wifi_candidates.sort(
        key=lambda x: (
            not x.is_virtual,
            x.is_up,
            x.is_running,
            bool(x.ipv4_addresses),
            x.friendly_name.lower() == "wi-fi",
        ),
        reverse=True,
    )
    best = wifi_candidates[0]
    if not best.is_up and not best.ipv4_addresses:
        raise InterfaceAccessError(
            f"Wi-Fi adapter '{best.friendly_name or best.description or best.name}' appears disconnected "
            f"(no IPv4 address and interface not Up)."
        )
    return best


# =============================================================================
# Live Capture Streaming Reader
# =============================================================================

class NpcapLiveReader:
    """
    Streaming Npcap live packet reader that yields normalized `ParsedPacket` objects.

    Supports automatic Wi-Fi selection, graceful thread-safe shutdown via `stop()`,
    read timeouts, BPF kernel filtering, link-type validation, and strict zero-payload
    retention matching `PcapStreamReader`.
    """

    def __init__(
        self,
        interface: Optional[str] = None,
        *,
        snaplen: int = DEFAULT_SNAPLEN,
        promiscuous: bool = False,
        read_timeout_ms: int = DEFAULT_READ_TIMEOUT_MS,
        buffer_size_bytes: int = DEFAULT_BUFFER_SIZE_BYTES,
        bpf_filter: Optional[str] = None,
        backend: Optional[LiveCaptureBackend] = None,
    ):
        if snaplen <= 0:
            raise ValueError(f"snaplen must be positive, got {snaplen}.")
        if read_timeout_ms <= 0:
            raise ValueError(f"read_timeout_ms must be positive, got {read_timeout_ms}.")
        if buffer_size_bytes < 0:
            raise ValueError(f"buffer_size_bytes must be non-negative, got {buffer_size_bytes}.")

        self._backend: LiveCaptureBackend = backend or NpcapCtypesBackend()
        self.interface_info: NetworkInterfaceInfo = select_wifi_interface(
            interface=interface,
            backend=self._backend,
        )

        self._stop_event = threading.Event()
        self._handle_lock = threading.Lock()
        self._handle: Any = None
        self._closed = False

        self.diagnostics = LiveCaptureDiagnostics(
            interface_name=self.interface_info.name,
            interface_description=self.interface_info.description,
            friendly_name=self.interface_info.friendly_name,
            npcap_version=self._backend.get_version(),
            promiscuous=promiscuous,
            snaplen=snaplen,
            read_timeout_ms=read_timeout_ms,
            bpf_filter=bpf_filter,
        )

        handle, link_type, warnings = self._backend.open_capture(
            device_name=self.interface_info.name,
            snaplen=snaplen,
            promiscuous=promiscuous,
            timeout_ms=read_timeout_ms,
            buffer_size_bytes=buffer_size_bytes,
            bpf_filter=bpf_filter,
        )
        self._handle = handle
        self.diagnostics.warnings.extend(warnings)

        try:
            self._validate_link_type(link_type)
        except Exception:
            self.close()
            raise

    def _validate_link_type(self, link_type: int) -> None:
        self.diagnostics.link_type = link_type
        self.diagnostics.packet_diagnostics.format = "npcap_live"
        self.diagnostics.packet_diagnostics.link_type = link_type

        if link_type == DLT_LINUX_SLL2:
            raise UnsupportedLiveLinkTypeError(
                "Linux Cooked Capture v2 (SLL2, LinkType 276) is not supported."
            )
        if link_type in (DLT_IEEE802_11, DLT_IEEE802_11_RADIO):
            raise UnsupportedLiveLinkTypeError(
                f"Raw 802.11 monitor-mode link type ({link_type}) is not supported in Phase 1. "
                "Capture in standard NDIS Ethernet-emulated mode (Dot11Support=0 / DLT_EN10MB)."
            )
        if link_type not in SUPPORTED_LINK_TYPES:
            raise UnsupportedLiveLinkTypeError(
                f"Unsupported live interface link type {link_type}. "
                f"Supported types: {sorted(SUPPORTED_LINK_TYPES)}."
            )

        name = SUPPORTED_LINK_TYPES[link_type]
        self.diagnostics.link_type_name = name
        self.diagnostics.packet_diagnostics.link_type_name = name

    def __enter__(self) -> "NpcapLiveReader":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop(reason="context_exit")
        self.close()

    @property
    def is_running(self) -> bool:
        return (not self._stop_event.is_set()) and (not self._closed) and (self._handle is not None)

    def stop(self, reason: str = "requested") -> None:
        """
        Thread-safe graceful shutdown signal.
        Sets the stop flag and calls `pcap_breakloop` so any blocked `pcap_next_ex` wakes immediately.
        """
        self._stop_event.set()
        self.diagnostics.stopped_by_user = True
        if not self.diagnostics.stop_reason:
            self.diagnostics.stop_reason = reason

        with self._handle_lock:
            if self._handle is not None and not self._closed:
                try:
                    self._backend.breakloop(self._handle)
                except Exception as exc:
                    self.diagnostics.warnings.append(f"pcap_breakloop warning: {exc}")

    def _refresh_kernel_stats_locked(self) -> None:
        if self._handle is None or self._closed:
            return
        try:
            stats = self._backend.get_stats(self._handle)
        except Exception:
            stats = None
        if stats is not None:
            recv, drop, ifdrop = stats
            self.diagnostics.kernel_packets_received = recv
            self.diagnostics.kernel_packets_dropped = drop
            self.diagnostics.interface_packets_dropped = ifdrop

    def close(self) -> None:
        """Idempotently refreshes kernel stats and closes the Npcap handle."""
        with self._handle_lock:
            if self._closed or self._handle is None:
                self._closed = True
                return
            self._refresh_kernel_stats_locked()
            handle = self._handle
            self._handle = None
            self._closed = True

        self._backend.close_capture(handle)

    def read_packets(
        self,
        *,
        max_packets: Optional[int] = None,
        duration_sec: Optional[float] = None,
    ) -> Generator[ParsedPacket, None, None]:
        """
        Streams decoded `ParsedPacket` records from the open Npcap interface until
        `stop()` is called, `max_packets` raw frames are processed, or `duration_sec` elapses.
        """
        if max_packets is not None and max_packets < 0:
            raise ValueError(f"max_packets must be non-negative, got {max_packets}.")
        if duration_sec is not None and duration_sec < 0.0:
            raise ValueError(f"duration_sec must be non-negative, got {duration_sec}.")
        if self._closed or self._handle is None:
            raise CaptureSessionError("Cannot read packets from a closed NpcapLiveReader.")

        deadline = (time.monotonic() + duration_sec) if duration_sec is not None else None
        link_type = self.diagnostics.link_type
        pkt_diag = self.diagnostics.packet_diagnostics

        try:
            while not self._stop_event.is_set():
                if max_packets is not None and pkt_diag.total_packets_read >= max_packets:
                    self.diagnostics.stop_reason = self.diagnostics.stop_reason or "max_packets_reached"
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    self.diagnostics.stop_reason = self.diagnostics.stop_reason or "duration_elapsed"
                    break

                rc, frame, err_msg = self._backend.next_packet(self._handle)

                if rc == PCAP_NEXT_EX_PACKET and frame is not None:
                    parsed = decode_raw_packet(
                        ts=frame.timestamp,
                        raw_buf=frame.data,
                        link_type=link_type,
                        diagnostics=pkt_diag,
                    )
                    del frame
                    if parsed is not None:
                        self.diagnostics.packets_yielded += 1
                        yield parsed
                elif rc == PCAP_NEXT_EX_TIMEOUT:
                    self.diagnostics.timeouts_observed += 1
                    continue
                elif rc == PCAP_NEXT_EX_BREAKLOOP:
                    self.diagnostics.stopped_by_user = True
                    self.diagnostics.stop_reason = self.diagnostics.stop_reason or "breakloop"
                    break
                else:
                    msg = err_msg or f"pcap_next_ex failed with code {rc}"
                    self.diagnostics.warnings.append(msg)
                    self.diagnostics.stop_reason = f"capture_error:{rc}"
                    raise CaptureSessionError(
                        f"Live capture error on '{self.interface_info.name}' ({rc}): {msg}"
                    )
        finally:
            with self._handle_lock:
                self._refresh_kernel_stats_locked()


__all__ = [
    "NPCAP_DLL_DIR",
    "WindowsTimeval",
    "PcapPkthdr",
    "PcapStat",
    "BpfProgram",
    "LiveCaptureError",
    "NpcapNotAvailableError",
    "InterfaceNotFoundError",
    "InterfaceAccessError",
    "UnsupportedLiveLinkTypeError",
    "CaptureSessionError",
    "WindowsAdapterMeta",
    "NetworkInterfaceInfo",
    "RawCapturedFrame",
    "RawPcapDevice",
    "LiveCaptureDiagnostics",
    "LiveCaptureBackend",
    "NpcapCtypesBackend",
    "list_capture_interfaces",
    "select_wifi_interface",
    "NpcapLiveReader",
]
