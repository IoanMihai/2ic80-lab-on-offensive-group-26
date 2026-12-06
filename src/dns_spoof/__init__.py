"""DNS spoofing component of the MITM pipeline."""

from .rules import SpoofRules

__all__ = ["DnsSpoofer", "SpoofRules"]


def __getattr__(name):
    if name == "DnsSpoofer":
        from .spoofer import DnsSpoofer

        return DnsSpoofer
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
