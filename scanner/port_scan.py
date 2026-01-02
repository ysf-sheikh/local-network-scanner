import socket
from typing import List


class PortScanner:
    def __init__(self, timeout: float = 0.5):
        self.timeout = timeout
        self.common_ports = [22, 80, 443, 3389, 8080]

    def scan_ports(self, ip: str) -> List[int]:
        open_ports = []

        for port in self.common_ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)

        return open_ports
