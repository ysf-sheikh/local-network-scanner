#!/usr/bin/env python3
"""
Command-line interface for the local network scanner.

This CLI orchestrates:
- Network discovery (ARP scan)
- Optional port scanning
- Device fingerprinting
- Optional CSV export
"""

import argparse
import sys
from typing import Optional, List

from network_scanner.scanner.network_scan import NetworkScanner
from network_scanner.scanner.port_scan import PortScanner
from network_scanner.scanner.fingerprint import DeviceFingerprinter
from network_scanner.utils.exporter import CSVExporter
from network_scanner.utils.helpers import (
    get_default_subnet,
    validate_subnet,
    print_table,
    warn,
    info,
    error,
)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """
    Parse CLI arguments.

    Returns:
        Parsed argparse namespace with scan options.
    """
    parser = argparse.ArgumentParser(
        description="CLI Local Network Scanner with Device Fingerprinting",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    parser.add_argument("--scan", action="store_true", help="Run network scan")
    parser.add_argument("--ports", action="store_true", help="Enable port scanning")
    parser.add_argument("--export", action="store_true", help="Export results to CSV")
    parser.add_argument("--subnet", type=str, help="Override subnet (CIDR)")

    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    """
    Main execution pipeline:
    1. Parse arguments
    2. Validate subnet
    3. Run network scan
    4. Enrich devices with fingerprinting
    5. Optional port scanning
    6. Display and optionally export results
    """
    args = parse_args(argv)

    # Ensure scanning is explicitly enabled
    if not args.scan:
        error("No action specified. Use --scan.")
        sys.exit(1)

    # Determine subnet (user-provided or auto-detected)
    if args.subnet:
        if not validate_subnet(args.subnet):
            error(f"Invalid subnet: {args.subnet}")
            sys.exit(1)
        subnet = args.subnet
    else:
        subnet = get_default_subnet()
        if not subnet:
            error("Could not determine subnet. Use --subnet.")
            sys.exit(1)

    info(f"Using subnet: {subnet}")

    # Initialize scanners and tools
    network_scanner = NetworkScanner(subnet)
    port_scanner = PortScanner() if args.ports else None
    fingerprinter = DeviceFingerprinter()
    exporter = CSVExporter()

    # Step 1: Network discovery
    info("Starting ARP scan...")
    try:
        devices = network_scanner.scan()
    except PermissionError as e:
        error(str(e))
        error("Run with sudo/admin privileges.")
        sys.exit(1)

    if not devices:
        warn("No devices found.")
        return

    info(f"Discovered {len(devices)} devices")

    # Step 2: Device fingerprinting
    info("Fingerprinting devices...")
    for device in devices:
        fingerprinter.enrich_device(device)

    # Step 3: Optional port scanning
    if port_scanner:
        info("Scanning ports...")
        for device in devices:
            device["ports"] = port_scanner.scan_ports(device["ip"])
    else:
        for device in devices:
            device["ports"] = []

    # Step 4: Format output table
    headers = ["IP", "MAC", "Vendor", "Hostname", "Ports", "Device Type"]
    rows = []

    for d in devices:
        rows.append([
            d.get("ip"),
            d.get("mac"),
            d.get("vendor", "Unknown"),
            d.get("hostname", "Unknown"),
            ",".join(map(str, d["ports"])) or "-",
            d.get("device_type", "Unknown"),
        ])

    print()
    print_table(headers, rows)
    print()

    # Step 5: Optional export
    if args.export:
        path = exporter.export(devices)
        info(f"Exported results to {path}")


if __name__ == "__main__":
    main()
