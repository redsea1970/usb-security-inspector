"""USB connection monitoring based on read-only device snapshots."""

from datetime import UTC, datetime

from usb_security_inspector.models import EventType, USBDevice, USBEvent


def detect_device_changes(
    previous: list[USBDevice],
    current: list[USBDevice],
) -> list[USBEvent]:
    """Detect device connections and disconnections between snapshots."""
    previous_devices = {device.device_id: device for device in previous}
    current_devices = {device.device_id: device for device in current}

    timestamp = datetime.now(UTC)
    events: list[USBEvent] = []

    for device_id in sorted(current_devices.keys() - previous_devices.keys()):
        device = current_devices[device_id]
        events.append(
            USBEvent(
                device_id=device_id,
                event_type=EventType.CONNECTED,
                timestamp=timestamp,
                device_name=device.name,
            )
        )

    for device_id in sorted(previous_devices.keys() - current_devices.keys()):
        device = previous_devices[device_id]
        events.append(
            USBEvent(
                device_id=device_id,
                event_type=EventType.DISCONNECTED,
                timestamp=timestamp,
                device_name=device.name,
            )
        )

    return events
