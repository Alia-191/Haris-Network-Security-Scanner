"""Offline CVE matching: compare a detected version with known ranges.

A match means "this version number is in the affected range". Linux
distributions often fix a bug without changing the version, so a match is
always reported as potential, never as confirmed.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources

_SUFFIXES = [
    (re.compile(r"^[._-]?(?:rc|beta|alpha|dev)(\d*)", re.I), lambda m: (-1, int(m.group(1) or 0))),
    (re.compile(r"^p(\d+)"), lambda m: (1, int(m.group(1)))),
    (re.compile(r"^([a-z])(?![a-z])"), lambda m: (2, ord(m.group(1)))),
]


def version_key(version: str) -> tuple:
    """Sort key for versions such as 9.6p1, 1.3.5b, 1.3.5rc4 and 4.99.3."""
    match = re.match(r"\d+(?:\.\d+)*", version)
    if not match:
        raise ValueError(f"not a version: {version!r}")
    numbers = [int(n) for n in match.group().split(".")][:4]
    numbers += [0] * (4 - len(numbers))
    for pattern, build in _SUFFIXES:
        if suffix := pattern.match(version[match.end():]):
            return (*numbers, *build(suffix))
    return (*numbers, 0, 0)


@lru_cache
def load_rules() -> dict:
    return json.loads(resources.files("haris").joinpath("data/cve_rules.json").read_text(encoding="utf-8"))


def match(product: str, version: str) -> list[dict]:
    if not product or not version:
        return []
    try:
        current = version_key(version)
    except ValueError:
        return []
    return [
        rule for rule in load_rules()["rules"]
        if rule["product"] == product
        and any(
            (low is None or version_key(low) <= current) and current < version_key(high)
            for low, high in rule["ranges"]
        )
    ]
