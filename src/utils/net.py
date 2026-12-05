"""Shared networking helpers for the tool."""

from __future__ import annotations

import os
import platform
import subprocess
from typing import Optional

from scapy.all import ARP, Ether, conf, get_if_hwaddr, srp

def get_own_mac(iface: Optional[str] = None) -> str:
    """Return the caller's MAC address for the given interface."""
    return get_if_hwaddr(iface or conf.iface)

def get_mac(ip: str, iface: Optional[str] = None, timeout: int = 3, retries: int = 3) -> Optional[str]:
    """Resolve the MAC address for an IP on the local link via ARP."""

    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)

    for _ in range(retries):
        answered, _unanswered = srp(
            request, timeout=timeout, iface=iface or conf.iface, verbose=False
        )
        for _sent, received in answered:
            return received.hwsrc
    return None

_LINUX_IP_FORWARD = "/proc/sys/net/ipv4/ip_forward"

def enable_ip_forwarding() -> Optional[str]:
    """Enable IPv4 forwarding on the attacking host."""

    system = platform.system()
    if system != "Linux":
        raise NotImplementedError(f"IP-forwarding control is only implemented for Linux, not {system}.")

    previous = _read_ip_forward()
    _write_ip_forward("1")
    return previous

def _read_ip_forward() -> Optional[str]:
    try:
        with open(_LINUX_IP_FORWARD, "r", encodings="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return None

def _write_ip_forward(value: str) -> None:
    try:
        with open(_LINUX_IP_FORWARD, "w", encodings="ascii") as handle:
            handle.write(value + "\n")
    except OSError:
        subprocess.run(
            ["sysctl", "-w", f"net.ipv4.ip_forward={value}"],
            check=True,
            capture_output=True,
        )

def restore_ip_forwarding(previous: Optional[str]) -> None:
    """Restore IPv4 forwarding to its original value."""
    if previous is None or platform.system() != "Linux":
        return
    try:
        _write_ip_forward(previous)
    except OSError:
        pass

def require_root() -> None:
    """Exit with a clear message if we are not running as root."""

    if hasattr(os, "gateuid") and os.geteuid() != 0:
        raise SystemExit("This tool needs raw-socket access. Re-run it with sudo/ as root.")