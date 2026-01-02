import csv
from typing import List, Dict, Any
from network_scanner.utils.helpers import ensure_output_dir, current_timestamp_iso


class CSVExporter:
    def __init__(self, output_path="network_scanner/output/scan_results.csv"):
        self.output_path = output_path

    def export(self, devices: List[Dict[str, Any]]) -> str:
        ensure_output_dir(self.output_path)

        with open(self.output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["IP", "MAC", "Vendor", "Hostname", "Ports", "Device Type", "Timestamp"])

            ts = current_timestamp_iso()
            for d in devices:
                writer.writerow([
                    d.get("ip"),
                    d.get("mac"),
                    d.get("vendor"),
                    d.get("hostname"),
                    ",".join(map(str, d.get("ports", []))),
                    d.get("device_type"),
                    ts
                ])

        return self.output_path
