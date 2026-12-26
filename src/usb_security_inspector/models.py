"""Core data models for USB inspection."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class EventType(StrEnum):
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True, slots=True)
class USBDevice:
    device_id: str
    name: str
    vendor_id: str | None
    product_id: str | None
    manufacturer: str | None
    description: str | None
    is_present: bool = True


@dataclass(frozen=True, slots=True)
class USBEvent:
    device_id: str
    event_type: EventType
    timestamp: datetime
    device_name: str


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    level: RiskLevel
    score: int
    reasons: tuple[str, ...]
