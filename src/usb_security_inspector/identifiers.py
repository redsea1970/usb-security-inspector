"""Privacy-conscious USB device identification."""

import hashlib


def normalize_hardware_id(value: str | None) -> str | None:
    """Normalize a USB hardware identifier such as VID_0781."""
    if not value:
        return None

    normalized = value.strip().upper().replace("&", "")
    return normalized or None


def device_fingerprint(
    vendor_id: str | None,
    product_id: str | None,
    serial_number: str | None = None,
    hardware_id: str | None = None,
) -> str:
    """Create a stable SHA-256 fingerprint without exposing the serial number."""
    parts = (
        normalize_hardware_id(vendor_id) or "",
        normalize_hardware_id(product_id) or "",
        normalize_hardware_id(hardware_id) or "",
        (serial_number or "").strip(),
    )
    payload = "|".join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()