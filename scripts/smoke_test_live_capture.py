"""
Manual Smoke Test for Actual Windows Npcap Wi-Fi Live Packet Capture (Task 4C).

Executes real live capture using `src/ingestion/live_capture.py` against the Windows
physical Wi-Fi adapter (never falling back to loopback), decodes packets in-flight into
`ParsedPacket` records without saving raw packets or touching the application database,
and prints adapter details, datalink metadata, protocol counts, filtered/unsupported counts,
and kernel drop statistics.

Usage (from project root):
    .\\.venv\\Scripts\\python.exe scripts\\smoke_test_live_capture.py
    .\\.venv\\Scripts\\python.exe scripts\\smoke_test_live_capture.py --duration 30 --interface Wi-Fi
"""

import argparse
from pathlib import Path
import signal
import sys
import time
from typing import Optional

# Ensure project root is importable when invoked directly as `python scripts/smoke_test_live_capture.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.ingestion.live_capture import (  # noqa: E402
    LiveCaptureError,
    NpcapCtypesBackend,
    NpcapLiveReader,
    list_capture_interfaces,
    select_wifi_interface,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Live Windows Npcap Wi-Fi capture smoke test (no raw packet storage)."
    )
    parser.add_argument(
        "--interface",
        default="Wi-Fi",
        help="Target Npcap/Windows adapter selector (default: 'Wi-Fi').",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=30.0,
        help="Capture duration in seconds (default: 30.0).",
    )
    parser.add_argument(
        "--read-timeout-ms",
        type=int,
        default=250,
        help="Npcap read timeout in milliseconds (default: 250).",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List Npcap-visible interfaces and exit without capturing.",
    )
    return parser.parse_args()


def print_available_interfaces(backend: NpcapCtypesBackend, stream=sys.stdout) -> None:
    interfaces = list_capture_interfaces(backend=backend)
    print(f"Npcap version: {backend.get_version()}", file=stream)
    print(f"Npcap-visible interfaces ({len(interfaces)}):", file=stream)
    for idx, iface in enumerate(interfaces, start=1):
        ips = ", ".join(iface.ipv4_addresses) if iface.ipv4_addresses else "none"
        print(
            f"  [{idx}] name={iface.name} | friendly={iface.friendly_name or 'N/A'} | "
            f"desc={iface.description or 'N/A'} | wifi={iface.is_wifi} | "
            f"loopback={iface.is_loopback} | virtual={iface.is_virtual} | up={iface.is_up} | ipv4={ips}",
            file=stream,
        )


def main() -> int:
    args = parse_args()
    if args.duration <= 0:
        print("Error: --duration must be positive.", file=sys.stderr)
        return 2

    try:
        backend = NpcapCtypesBackend()
    except LiveCaptureError as exc:
        print(f"[ERROR] Npcap initialization failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1

    if args.list_interfaces:
        print_available_interfaces(backend)
        return 0

    try:
        target = select_wifi_interface(interface=args.interface, backend=backend)
    except (LiveCaptureError, ValueError) as exc:
        print(
            f"[ERROR] Failed to select Wi-Fi adapter {args.interface!r} ({type(exc).__name__}): {exc}",
            file=sys.stderr,
        )
        print("\nEnumerated interfaces in the current execution context:", file=sys.stderr)
        try:
            print_available_interfaces(backend, stream=sys.stderr)
        except Exception as list_exc:
            print(f"  (Unable to list interfaces: {list_exc})", file=sys.stderr)
        print(
            "\nNote: If only loopback is visible or access is denied, execute this command "
            "outside restricted sandboxes (or in an Administrator PowerShell if Npcap AdminOnly=1).",
            file=sys.stderr,
        )
        return 1

    if target.is_loopback or "loopback" in target.name.lower():
        print(
            f"[ERROR] Refusing to run Wi-Fi smoke test on loopback adapter: {target.name}",
            file=sys.stderr,
        )
        return 1

    print("=" * 72)
    print("Windows Npcap Live Wi-Fi Capture Smoke Test")
    print("=" * 72)
    print(f"Adapter Friendly Name : {target.friendly_name or 'N/A'}")
    print(f"Adapter Description   : {target.description or 'N/A'}")
    print(f"Npcap Device Path     : {target.name}")
    print(f"IPv4 Addresses        : {', '.join(target.ipv4_addresses) or 'none'}")
    print(f"IPv4 Subnets          : {', '.join(target.ipv4_subnets) or 'none'}")
    print(f"Capture Duration (s)  : {args.duration:.1f}")
    print("Raw Packet Storage    : DISABLED (ephemeral in-flight ParsedPacket only)")
    print("Database Persistence  : DISABLED")
    print("-" * 72)
    print("Opening Npcap capture handle... Press Ctrl+C to stop early.\n")

    reader: Optional[NpcapLiveReader] = None
    prev_sigint_handler = signal.getsignal(signal.SIGINT)
    start_wall = time.monotonic()

    def _handle_sigint(signum, frame):
        print("\n[INFO] Ctrl+C received; stopping Npcap live capture gracefully...")
        if reader is not None:
            reader.stop(reason="sigint_ctrl_c")

    try:
        with NpcapLiveReader(
            interface=target.name,
            promiscuous=False,
            read_timeout_ms=args.read_timeout_ms,
            bpf_filter=None,
            backend=backend,
        ) as active_reader:
            reader = active_reader
            signal.signal(signal.SIGINT, _handle_sigint)

            print(
                f"Capture Active | Npcap={active_reader.diagnostics.npcap_version} | "
                f"Datalink={active_reader.diagnostics.link_type} ({active_reader.diagnostics.link_type_name})"
            )

            last_progress = start_wall
            try:
                for _pkt in active_reader.read_packets(duration_sec=args.duration):
                    now = time.monotonic()
                    if now - last_progress >= 5.0:
                        pkt_diag = active_reader.diagnostics.packet_diagnostics
                        print(
                            f"  ... elapsed={now - start_wall:5.1f}s | "
                            f"frames={pkt_diag.total_packets_read} | "
                            f"ipv4_decoded={pkt_diag.ipv4_packets_parsed}"
                        )
                        last_progress = now
            except KeyboardInterrupt:
                print("\n[INFO] KeyboardInterrupt received; finalizing capture diagnostics...")
                active_reader.stop(reason="keyboard_interrupt")

        elapsed = time.monotonic() - start_wall
        diag = reader.diagnostics
        pdiag = diag.packet_diagnostics
        filtered_or_unsupported = (
            pdiag.ipv6_packets_filtered
            + pdiag.non_ip_packets_skipped
            + pdiag.fragment_packets_skipped
            + pdiag.unsupported_l4_protocol
            + pdiag.corrupted_packets_dropped
        )

        print("\n" + "=" * 72)
        print("Capture Summary & Diagnostics")
        print("=" * 72)
        print(f"Elapsed Wall Time (s)          : {elapsed:.2f}")
        print(f"Selected Adapter               : {diag.friendly_name or diag.interface_description}")
        print(f"Npcap Device Path              : {diag.interface_name}")
        print(f"Datalink Type                  : {diag.link_type} ({diag.link_type_name})")
        print(f"Stop Reason                    : {diag.stop_reason or 'completed'}")
        print(f"Total Captured Frames          : {pdiag.total_packets_read}")
        print(f"Decoded IPv4 Packets           : {pdiag.ipv4_packets_parsed}")
        print(f"  - TCP Packets                : {pdiag.tcp_packets_parsed}")
        print(f"  - UDP Packets                : {pdiag.udp_packets_parsed}")
        print(f"  - ICMP Packets               : {pdiag.icmp_packets_parsed}")
        print(f"Filtered / Unsupported Frames  : {filtered_or_unsupported}")
        print(f"  - IPv6 Filtered              : {pdiag.ipv6_packets_filtered}")
        print(f"  - Non-IP Skipped (ARP, etc.) : {pdiag.non_ip_packets_skipped}")
        print(f"  - Non-Initial IPv4 Frags     : {pdiag.fragment_packets_skipped}")
        print(f"  - Unsupported L4 Protocols   : {pdiag.unsupported_l4_protocol}")
        print(f"  - Corrupted Dropped          : {pdiag.corrupted_packets_dropped}")
        print(f"Kernel Packets Received        : {diag.kernel_packets_received}")
        print(f"Kernel Capture Drops (ps_drop) : {diag.kernel_packets_dropped}")
        print(f"Interface Drops (ps_ifdrop)    : {diag.interface_packets_dropped}")
        print(f"Read Timeouts Observed         : {diag.timeouts_observed}")
        if diag.warnings:
            print(f"Warnings                       : {diag.warnings}")
        print("=" * 72)

        if pdiag.total_packets_read == 0:
            print(
                "[WARN] Wi-Fi adapter opened cleanly, but 0 frames were captured during the window.",
                file=sys.stderr,
            )
            return 2

        return 0

    except LiveCaptureError as exc:
        print(
            f"[ERROR] Live capture failed ({type(exc).__name__}): {exc}",
            file=sys.stderr,
        )
        return 1
    finally:
        signal.signal(signal.SIGINT, prev_sigint_handler)


if __name__ == "__main__":
    raise SystemExit(main())
