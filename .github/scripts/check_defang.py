#!/usr/bin/env python3
"""Fail the build if any external indicator appears un-defanged in prose.

External IPs and domains are written defanged in documentation, indicator data
and rule metadata, for example 198.51.100[.]44 and models[.]litellm[.]cloud.

KQL IS DELIBERATELY EXEMPT. Queries are published exactly as they were run, so
they copy straight into Sentinel and reproduce the hunt. That applies to .kql
files and to the query bodies embedded in the Sentinel rule YAML and the ARM
template. The address in them, written here as 198.51.100[.]44, is an RFC 5737
TEST-NET-2 documentation address: reserved for documentation and not routable
on the public internet.

The patterns below are written with escaped dots so that this checker does not
match its own source and fail itself.
"""
from __future__ import annotations

import ipaddress
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

# Directories and files that are not scanned.
SKIP_DIRS = {".git", "report", "assets", "node_modules", "__pycache__"}
SKIP_SUFFIXES = {".pdf", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".zip", ".svg",
                 # Queries are published exactly as run: see the module docstring.
                 ".kql"}

# Known IRONSPINE indicators, in their forbidden un-defanged form.
KNOWN = [
    (re.compile(r"198\.51\.100\.44"), "198.51.100[.]44"),
    (re.compile(r"models\.litellm\.cloud"), "models[.]litellm[.]cloud"),
    (re.compile(r"\blitellm\.cloud\b"), "litellm[.]cloud"),
]

# Any bare IPv4 literal. Only genuine internal addressing is allowed, so that
# NovaBridge estate addresses such as 10.7.0.20 stay readable. Note that the
# standard library counts the TEST-NET documentation ranges as "private", and
# this incident uses one of them for attacker infrastructure, so the allow list
# below is explicit rather than relying on IPv4Address.is_private.
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\w.])")

# Four-part version strings look exactly like IPv4 literals. An ARM template's
# contentVersion field is the obvious case. The generic IP sweep skips lines
# that are plainly a version field; the known-indicator check above still runs
# on every line regardless.
VERSION_CONTEXT = re.compile(r"(?i)\b(content_?version|api_?version|schema_?version|version)\b\s*[\"\']?\s*[:=]")


ALLOWED_NETS = [
    ipaddress.IPv4Network("10.0.0.0/8"),        # RFC 1918
    ipaddress.IPv4Network("172.16.0.0/12"),     # RFC 1918
    ipaddress.IPv4Network("192.168.0.0/16"),    # RFC 1918
    ipaddress.IPv4Network("127.0.0.0/8"),       # loopback
    ipaddress.IPv4Network("169.254.0.0/16"),    # link local
    ipaddress.IPv4Network("224.0.0.0/4"),       # multicast
    ipaddress.IPv4Network("0.0.0.0/32"),        # unspecified
    ipaddress.IPv4Network("255.255.255.255/32"),  # broadcast
]


def is_allowed_ip(text: str) -> bool:
    """True if the literal is internal addressing rather than an indicator."""
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return True  # not a real address, e.g. a version string
    return any(addr in net for net in ALLOWED_NETS)


def iter_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        yield path


def main() -> int:
    failures: list[str] = []

    for path in iter_files():
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        rel = path.relative_to(ROOT)

        in_embedded_query = False
        query_indent = 0
        for lineno, line in enumerate(lines, 1):
            # The rule YAML and the ARM template carry the KQL inline. Those
            # query bodies are exempt for the same reason the .kql files are.
            if path.suffix.lower() in {".yaml", ".yml"}:
                if re.match(r"^(\s*)query:\s*[|>]", line):
                    in_embedded_query = True
                    query_indent = len(line) - len(line.lstrip())
                    continue
                if in_embedded_query:
                    if not line.strip():
                        continue
                    if (len(line) - len(line.lstrip())) > query_indent:
                        continue
                    in_embedded_query = False
            elif path.suffix.lower() == ".json":
                if re.match(r'^\s*"query"\s*:', line):
                    continue

            for pattern, defanged in KNOWN:
                if pattern.search(line):
                    failures.append(
                        f"{rel}:{lineno}: un-defanged indicator. Write it as {defanged}\n"
                        f"    {line.strip()[:120]}"
                    )
            if VERSION_CONTEXT.search(line):
                continue
            for match in IPV4.finditer(line):
                candidate = match.group(1)
                if not is_allowed_ip(candidate):
                    failures.append(
                        f"{rel}:{lineno}: un-defanged public IP {candidate}. "
                        f"Defang the third dot as [.]\n"
                        f"    {line.strip()[:120]}"
                    )

    if failures:
        print("Defang check FAILED\n")
        for failure in failures:
            print(f"  {failure}")
        print(f"\n{len(failures)} problem(s). Every external IP and domain must be defanged.")
        return 1

    print("Defang check passed: no un-defanged external indicators found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
