"""Command-line interface for USB Security Inspector."""

import argparse
import time
from pathlib import Path

from usb_security_inspector.collector import collect_usb_devices
from usb_security_inspector.database import USBDatabase
from usb_security_inspector.models import USBDevice
from usb_security_inspector.monitor import detect_device_changes
from usb_security_inspector.reporter import build_report, save_report


def _trusted_ids(database: USBDatabase) -> set[str]:
    return {str(item["device_id"]) for item in database.list_trusted_devices()}


def _print_devices(devices: list[USBDevice], trusted: set[str]) -> None:
    from usb_security_inspector.risk import assess_device

    if not devices:
        print("USB devices not found.")
        return

    for device in devices:
        assessment = assess_device(device, device.device_id in trusted)
        status = "TRUSTED" if device.device_id in trusted else "UNREGISTERED"
        print(
            f"[{status}] {device.name} "
            f"VID={device.vendor_id or 'N/A'} "
            f"PID={device.product_id or 'N/A'} "
            f"RISK={assessment.level.value.upper()} "
            f"SCORE={assessment.score}"
        )
        print(f"  ID: {device.device_id}")


def run_scan(database: USBDatabase, output: Path) -> int:
    devices = collect_usb_devices()
    trusted = _trusted_ids(database)
    _print_devices(devices, trusted)

    report = build_report(devices, trusted)
    save_report(report, output)

    print(f"\nDevices found: {len(devices)}")
    print(f"Trusted: {report['trusted_count']}")
    print(f"Unregistered: {report['untrusted_count']}")
    print(f"Report saved: {output}")
    return 0


def run_trust_add(database: USBDatabase, device_id: str) -> int:
    devices = collect_usb_devices()
    device = next((item for item in devices if item.device_id == device_id), None)

    if device is None:
        print("Device fingerprint not found in the current USB inventory.")
        return 1

    database.register_device(device)
    print(f"Device registered as trusted: {device.name}")
    return 0


def run_trust_list(database: USBDatabase) -> int:
    devices = database.list_trusted_devices()
    if not devices:
        print("Trusted-device registry is empty.")
        return 0

    for device in devices:
        print(
            f"{device['name']} "
            f"VID={device['vendor_id'] or 'N/A'} "
            f"PID={device['product_id'] or 'N/A'} "
            f"ID={device['device_id']}"
        )
    print(f"\nRegistered devices: {len(devices)}")
    return 0


def run_monitor(
    database: USBDatabase,
    interval: float,
    duration: float,
) -> int:
    print("USB monitoring started. Press Ctrl+C to stop.")
    previous = collect_usb_devices()
    deadline = time.monotonic() + duration

    try:
        while time.monotonic() < deadline:
            time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
            current = collect_usb_devices()
            events = detect_device_changes(previous, current)

            for event in events:
                database.save_event(event)
                print(
                    f"{event.timestamp.isoformat()} "
                    f"{event.event_type.value.upper()}: {event.device_name}"
                )

            previous = current
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")

    print(f"Event log entries: {len(database.list_events())}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="usb-inspector",
        description="Read-only USB device inventory and security inspection.",
    )
    parser.add_argument(
        "--database",
        type=Path,
        default=Path("reports/usb-inspector.db"),
        help="SQLite database path",
    )

    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Scan connected USB devices")
    scan.add_argument(
        "--output",
        type=Path,
        default=Path("reports/usb-inspection.json"),
        help="JSON report output path",
    )

    trust = commands.add_parser("trust", help="Manage trusted devices")
    trust_commands = trust.add_subparsers(dest="trust_command", required=True)
    add = trust_commands.add_parser("add", help="Register a currently connected device")
    add.add_argument("device_id", help="Device fingerprint from scan output")
    trust_commands.add_parser("list", help="List registered trusted devices")

    monitor = commands.add_parser("monitor", help="Monitor USB connection changes")
    monitor.add_argument("--interval", type=float, default=3.0)
    monitor.add_argument("--duration", type=float, default=60.0)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.interval <= 0 if args.command == "monitor" else False:
        parser.error("--interval must be positive")
    if args.duration <= 0 if args.command == "monitor" else False:
        parser.error("--duration must be positive")

    database = USBDatabase(args.database)

    if args.command == "scan":
        return run_scan(database, args.output)
    if args.command == "trust":
        if args.trust_command == "add":
            return run_trust_add(database, args.device_id)
        return run_trust_list(database)
    if args.command == "monitor":
        return run_monitor(database, args.interval, args.duration)

    parser.error("Unknown command")
    return 2
