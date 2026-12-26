"""Core tests for USB Security Inspector."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from usb_security_inspector.cli import build_parser
from usb_security_inspector.database import USBDatabase
from usb_security_inspector.identifiers import (
    device_fingerprint,
    normalize_hardware_id,
)
from usb_security_inspector.models import (
    EventType,
    RiskLevel,
    USBDevice,
    USBEvent,
)
from usb_security_inspector.monitor import detect_device_changes
from usb_security_inspector.reporter import build_report, save_report
from usb_security_inspector.risk import assess_device


def make_device(
    device_id: str = "device-1",
    name: str = "USB Flash Drive",
    vendor_id: str | None = "0781",
    product_id: str | None = "5567",
    manufacturer: str | None = "SanDisk",
) -> USBDevice:
    return USBDevice(
        device_id=device_id,
        name=name,
        vendor_id=vendor_id,
        product_id=product_id,
        manufacturer=manufacturer,
        description="USB storage",
    )


def test_normalize_hardware_id() -> None:
    assert normalize_hardware_id(" vid_0781& ") == "VID_0781"
    assert normalize_hardware_id(None) is None
    assert normalize_hardware_id("  ") is None


def test_device_fingerprint_is_stable() -> None:
    first = device_fingerprint("0781", "5567", serial_number="ABC")
    second = device_fingerprint("0781", "5567", serial_number="ABC")
    different = device_fingerprint("0781", "5567", serial_number="XYZ")

    assert first == second
    assert first != different
    assert len(first) == 64


def test_risk_assessment_for_unregistered_device() -> None:
    result = assess_device(make_device(), trusted=False)

    assert result.level == RiskLevel.LOW
    assert result.score == 15


def test_risk_assessment_for_trusted_device() -> None:
    result = assess_device(make_device(), trusted=True)

    assert result.level == RiskLevel.LOW
    assert result.score == 0


def test_risk_assessment_for_missing_identifiers() -> None:
    device = make_device(vendor_id=None, product_id=None, manufacturer=None)
    result = assess_device(device, trusted=True)

    assert result.level == RiskLevel.MEDIUM
    assert result.score == 45


def test_monitor_detects_connection_and_disconnection() -> None:
    previous = [make_device("old", "Old device")]
    current = [make_device("new", "New device")]

    events = detect_device_changes(previous, current)

    assert len(events) == 2
    assert {event.event_type for event in events} == {
        EventType.CONNECTED,
        EventType.DISCONNECTED,
    }


def test_monitor_ignores_unchanged_devices() -> None:
    device = make_device()

    assert detect_device_changes([device], [device]) == []


def test_database_registers_and_updates_trusted_device(
    tmp_path: Path,
) -> None:
    database = USBDatabase(tmp_path / "usb.db")
    device = make_device()

    database.register_device(device)

    assert database.is_trusted(device.device_id)
    assert len(database.list_trusted_devices()) == 1

    updated = make_device(name="Updated USB device")
    database.register_device(updated)

    assert len(database.list_trusted_devices()) == 1
    assert database.list_trusted_devices()[0]["name"] == "Updated USB device"


def test_database_stores_and_lists_events(tmp_path: Path) -> None:
    database = USBDatabase(tmp_path / "events.db")
    event = USBEvent(
        device_id="device-1",
        event_type=EventType.CONNECTED,
        timestamp=datetime.now(UTC),
        device_name="USB Flash Drive",
    )

    database.save_event(event)

    events = database.list_events()

    assert len(events) == 1
    assert events[0]["event_type"] == "connected"


def test_database_rejects_non_positive_event_limit(tmp_path: Path) -> None:
    database = USBDatabase(tmp_path / "events.db")

    with pytest.raises(ValueError, match="limit must be positive"):
        database.list_events(0)


def test_report_contains_trust_and_risk_information(tmp_path: Path) -> None:
    device = make_device()
    report = build_report([device], set())

    assert report["device_count"] == 1
    assert report["trusted_count"] == 0
    assert report["untrusted_count"] == 1
    assert report["devices"][0]["risk"]["level"] == "low"

    output = save_report(report, tmp_path / "report.json")
    loaded = json.loads(output.read_text(encoding="utf-8"))

    assert loaded["device_count"] == 1


def test_cli_parser_accepts_commands() -> None:
    parser = build_parser()

    assert parser.parse_args(["scan"]).command == "scan"
    assert parser.parse_args(["trust", "list"]).trust_command == "list"
    assert parser.parse_args(["monitor"]).command == "monitor"





