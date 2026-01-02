import ipaddress
import json
import os
import socket
from datetime import datetime
from typing import Dict, List, Optional


def info(msg): print(f"[INFO] {msg}")
def warn(msg): print(f"[WARN] {msg}")
def error(msg): print(f"[ERROR] {msg}")


def get_local_ip() -> Optional[str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def get_default_subnet() -> Optional[str]:
    ip = get_local_ip()
    if not ip:
        return None
    return ".".join(ip.split(".")[:3]) + ".0/24"


def validate_subnet(subnet: str) -> bool:
    try:
        ipaddress.ip_network(subnet, strict=False)
        return True
    except ValueError:
        return False


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Unknown"


def load_mac_vendors(path: str) -> Dict[str, str]:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return {k.upper(): v for k, v in json.load(f).items()}


def ensure_output_dir(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)


def current_timestamp_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"


def print_table(headers: List[str], rows: List[List[str]]) -> None:
    widths = [max(len(str(cell)) for cell in col) for col in zip(headers, *rows)]
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print("  ".join(str(c).ljust(w) for c, w in zip(row, widths)))
