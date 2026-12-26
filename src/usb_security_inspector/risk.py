"""Transparent rule-based USB device risk assessment."""

from usb_security_inspector.models import RiskAssessment, RiskLevel, USBDevice


def assess_device(device: USBDevice, trusted: bool) -> RiskAssessment:
    """Calculate a risk score using documented inspection rules."""
    score = 0
    reasons: list[str] = []

    if not trusted:
        score += 15
        reasons.append("Device is not registered in the trusted-device database")

    if not device.vendor_id or not device.product_id:
        score += 35
        reasons.append("Vendor ID or Product ID could not be identified")

    if not device.manufacturer:
        score += 10
        reasons.append("Manufacturer information is unavailable")

    if not device.name or device.name == "Unknown USB device":
        score += 10
        reasons.append("Device name is unavailable or generic")

    score = min(score, 100)

    if score >= 60:
        level = RiskLevel.HIGH
    elif score >= 30:
        level = RiskLevel.MEDIUM
    else:
        level = RiskLevel.LOW

    if not reasons:
        reasons.append("No configured risk indicators were detected")

    return RiskAssessment(
        level=level,
        score=score,
        reasons=tuple(reasons),
    )
