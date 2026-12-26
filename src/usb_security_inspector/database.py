"""SQLite storage for trusted USB devices and inspection events."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from usb_security_inspector.models import USBDevice, USBEvent


class USBDatabase:
    """Manage the trusted-device registry and USB event history."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS trusted_devices (
                    device_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    vendor_id TEXT,
                    product_id TEXT,
                    manufacturer TEXT,
                    description TEXT,
                    registered_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS usb_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    device_name TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_usb_events_timestamp
                ON usb_events(timestamp);
                """
            )

    def register_device(self, device: USBDevice) -> None:
        """Add a device to the trusted registry or update its metadata."""
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO trusted_devices (
                    device_id, name, vendor_id, product_id,
                    manufacturer, description, registered_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    name = excluded.name,
                    vendor_id = excluded.vendor_id,
                    product_id = excluded.product_id,
                    manufacturer = excluded.manufacturer,
                    description = excluded.description
                """,
                (
                    device.device_id,
                    device.name,
                    device.vendor_id,
                    device.product_id,
                    device.manufacturer,
                    device.description,
                    datetime.now(UTC).isoformat(),
                ),
            )

    def is_trusted(self, device_id: str) -> bool:
        """Return whether a device fingerprint is registered as trusted."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM trusted_devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
        return row is not None

    def list_trusted_devices(self) -> list[dict[str, str | None]]:
        """Return registered devices without exposing private serial numbers."""
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT device_id, name, vendor_id, product_id,
                       manufacturer, description, registered_at
                FROM trusted_devices
                ORDER BY name
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def save_event(self, event: USBEvent) -> None:
        """Append a connection or disconnection event."""
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO usb_events (
                    device_id, event_type, timestamp, device_name
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    event.device_id,
                    event.event_type.value,
                    event.timestamp.isoformat(),
                    event.device_name,
                ),
            )

    def list_events(self, limit: int = 100) -> list[dict[str, str | int]]:
        """Return the most recent events."""
        if limit < 1:
            raise ValueError("limit must be positive")

        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, device_id, event_type, timestamp, device_name
                FROM usb_events
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]
