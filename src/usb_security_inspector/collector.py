"""Read-only USB device discovery on Windows."""

import base64
import json
import platform
import re
import subprocess

from usb_security_inspector.identifiers import device_fingerprint
from usb_security_inspector.models import USBDevice

POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$devices = @(
    Get-PnpDevice -PresentOnly |
    Where-Object {
        $_.InstanceId -match '^(USB|USBSTOR)\\'
    } |
    ForEach-Object {
        $hardwareIds = @(
            (Get-PnpDeviceProperty -InstanceId $_.InstanceId `
                -KeyName 'DEVPKEY_Device_HardwareIds' `
                -ErrorAction SilentlyContinue).Data
        )
        [PSCustomObject]@{
            Name = $_.FriendlyName
            InstanceId = $_.InstanceId
            Manufacturer = $_.Manufacturer
            Class = $_.Class
            HardwareIds = $hardwareIds
        }
    }
)
$json = ConvertTo-Json -InputObject $devices -Depth 4 -Compress
[Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($json))
"""


def _extract_usb_ids(hardware_ids: list[str]) -> tuple[str | None, str | None]:
    """Extract VID and PID from Windows hardware identifiers."""
    for hardware_id in hardware_ids:
        vendor_match = re.search(r"VID_([0-9A-F]{4})", hardware_id, re.IGNORECASE)
        product_match = re.search(r"PID_([0-9A-F]{4})", hardware_id, re.IGNORECASE)
        if vendor_match and product_match:
            return vendor_match.group(1).upper(), product_match.group(1).upper()
    return None, None


def collect_usb_devices() -> list[USBDevice]:
    """Discover currently present USB devices without changing system state."""
    if platform.system() != "Windows":
        raise OSError("USB discovery currently supports Windows only")

    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            POWERSHELL_SCRIPT,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=True,
    )

    output = result.stdout.strip()
    if not output:
        return []

    raw_devices = json.loads(base64.b64decode(output).decode("utf-16le"))
    if isinstance(raw_devices, dict):
        raw_devices = [raw_devices]

    devices: list[USBDevice] = []
    for item in raw_devices:
        instance_id = str(item.get("InstanceId") or "")
        hardware_ids = item.get("HardwareIds") or []
        if isinstance(hardware_ids, str):
            hardware_ids = [hardware_ids]

        vendor_id, product_id = _extract_usb_ids(hardware_ids)
        hardware_id = instance_id
        fingerprint = device_fingerprint(
            vendor_id,
            product_id,
            hardware_id=hardware_id,
        )

        devices.append(
            USBDevice(
                device_id=fingerprint,
                name=str(item.get("Name") or "Unknown USB device"),
                vendor_id=vendor_id,
                product_id=product_id,
                manufacturer=item.get("Manufacturer"),
                description=item.get("Class"),
            )
        )

    return devices


