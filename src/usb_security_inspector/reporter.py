"""JSON inspection report generation."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from usb_security_inspector.models import USBDevice
from usb_security_inspector.risk import assess_device


def build_report(
    devices: list[USBDevice],
    trusted_ids: set[str],
) -> dict[str, Any]:
    """Build a privacy-conscious USB inspection report."""
    results = []

    for device in devices:
        assessment = assess_device(device, device.device_id in trusted_ids)
        results.append(
            {
                "device_id": device.device_id,
                "name": device.name,
                "vendor_id": device.vendor_id,
                "product_id": device.product_id,
                "manufacturer": device.manufacturer,
                "description": device.description,
                "trusted": device.device_id in trusted_ids,
                "risk": {
                    "level": assessment.level.value,
                    "score": assessment.score,
                    "reasons": list(assessment.reasons),
                },
            }
        )

    return {
        "report_type": "USB Security Inspection",
        "generated_at": datetime.now(UTC).isoformat(),
        "device_count": len(results),
        "trusted_count": sum(item["trusted"] for item in results),
        "untrusted_count": sum(not item["trusted"] for item in results),
        "devices": results,
    }


def save_report(report: dict[str, Any], output_path: str | Path) -> Path:
    """Save report as UTF-8 JSON."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return path
