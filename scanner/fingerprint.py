from typing import Dict, Any
from network_scanner.utils.helpers import load_mac_vendors, warn


class DeviceFingerprinter:
    def __init__(self, vendor_db_path: str = "network_scanner/data/mac_vendors.json"):
        self.vendors = load_mac_vendors(vendor_db_path)
        if not self.vendors:
            warn("MAC vendor database missing or empty")

    def enrich_device(self, device: Dict[str, Any]) -> None:
        mac = device.get("mac", "")
        oui = ":".join(mac.split(":")[:3])

        vendor = self.vendors.get(oui, "Unknown")
        device["vendor"] = vendor
        device["device_type"] = f"{vendor} Device" if vendor != "Unknown" else "Unknown"
