"""Domain -> IP matching rules for the DNS spoofer."""

from __future__ import annotations

import json
from typing import Dict, Iterable, Optional, Tuple


def _normalise(name: str) -> str:
    return name.rstrip(".").lower()


class SpoofRules:

    def __init__(self) -> None:
        # Kept as separate buckets so matching can prefer the most specific
        # rule without re-parsing patterns on every lookup.
        self._exact: Dict[str, str] = {}
        self._wildcard: Dict[str, str] = {}  # stores the suffix, e.g. "example.com"
        self._catch_all: Optional[str] = None

    def add(self, pattern: str, ip: str) -> "SpoofRules":
        """Register one pattern -> ip rule. Returns self so calls can chain."""
        pattern = _normalise(pattern)
        if pattern == "*":
            self._catch_all = ip
        elif pattern.startswith("*."):
            self._wildcard[pattern[2:]] = ip
        else:
            self._exact[pattern] = ip
        return self

    def add_many(self, items: Iterable[Tuple[str, str]]) -> "SpoofRules":
        for pattern, ip in items:
            self.add(pattern, ip)
        return self

    def match(self, qname: str) -> Optional[str]:
        """Return the spoof IP for a queried name, or None if no rule fits.

        Preference order: exact > wildcard (longest suffix) > catch-all.
        """
        name = _normalise(qname)

        if name in self._exact:
            return self._exact[name]

        best_suffix: Optional[str] = None
        for suffix in self._wildcard:
            if name == suffix or name.endswith("." + suffix):
                if best_suffix is None or len(suffix) > len(best_suffix):
                    best_suffix = suffix
        if best_suffix is not None:
            return self._wildcard[best_suffix]

        return self._catch_all

    def __len__(self) -> int:
        return len(self._exact) + len(self._wildcard) + (1 if self._catch_all else 0)

    def __bool__(self) -> bool:
        return len(self) > 0

    def describe(self) -> str:
        """Human-readable summary for logging at start-up."""
        lines = [f"{d} -> {ip}" for d, ip in sorted(self._exact.items())]
        lines += [f"*.{d} -> {ip}" for d, ip in sorted(self._wildcard.items())]
        if self._catch_all:
            lines.append(f"* -> {self._catch_all}")
        return "\n".join(f"  {line}" for line in lines) or "  (no rules)"

    @classmethod
    def from_pairs(cls, pairs: Iterable[str]) -> "SpoofRules":
        """Build from "domain=ip" strings, e.g. ["example.com=10.0.0.5"]."""
        rules = cls()
        for pair in pairs:
            if "=" not in pair:
                raise ValueError(f"Expected 'domain=ip', got {pair!r}")
            pattern, ip = pair.split("=", 1)
            rules.add(pattern.strip(), ip.strip())
        return rules

    @classmethod
    def from_file(cls, path: str) -> "SpoofRules":
        """Load rules from a file.

        JSON:   {"example.com": "10.0.0.5", "*.foo.com": "10.0.0.5"}
        or a plain hosts-style file, one rule per line:
                example.com   10.0.0.5
                # comments and blank lines are ignored
        """
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()

        rules = cls()
        stripped = text.lstrip()
        if stripped.startswith("{"):
            for pattern, ip in json.loads(text).items():
                rules.add(pattern, ip)
            return rules

        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 2:
                raise ValueError(f"Malformed rule line: {raw!r}")
            pattern, ip = parts
            rules.add(pattern, ip)
        return rules
