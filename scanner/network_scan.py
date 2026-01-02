from typing import List, Dict
from scapy.all import ARP, Ether, srp, conf

from network_scanner.utils.helpers import resolve_hostname, warn, info


class NetworkScanner:
    def __init__(self, subnet: str, timeout: float = 1.0) -> None:
        self.subnet = subnet
        self.timeout = timeout

        # Silence Scapy output
        conf.verb = 0


    def scan(self) -> List[Dict[str, str]]:
        try:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.subnet)
            answered, _ = srp(
                packet,
                timeout=self.timeout,
                retry=0
            )
        except PermissionError as e:
            raise PermissionError(
                "ARP scan requires administrator privileges"
            ) from e

        devices: List[Dict[str, str]] = []

        for _, received in answered:
            ip = received.psrc
            mac = received.hwsrc.upper()
            hostname = resolve_hostname(ip)

            print(f"[+] Found device: {ip} ({mac})")

            devices.append({
                "ip": ip,
                "mac": mac,
                "hostname": hostname,
            })

        if devices:
            info(f"ARP scan completed ({len(devices)} device(s) found)")
        else:
            warn("No ARP responses received")

        return devices
